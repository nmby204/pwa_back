// controllers/authController.js
const Usuario = require('../models/Usuario');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const config = require('../config'); // <-- Clave JWT centralizada
require('dotenv').config();


// CONFIGURACIÓN DE CORREO

const transporter = nodemailer.createTransport({
  service: process.env.EMAIL_SERVICE || 'Gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS
  }
});


// RECUPERAR NOMBRE DE USUARIO

exports.forgotUsername = async (req, res) => {
  try {
    const { email } = req.body;
    if (!email)
      return res.status(400).json({ success: false, message: 'Correo requerido' });

    const usuario = await Usuario.obtenerPorEmail(email);
    if (!usuario)
      return res.status(404).json({ success: false, message: 'No se encontró una cuenta con ese correo' });

    const mailOptions = {
      from: process.env.EMAIL_FROM || process.env.EMAIL_USER,
      to: email,
      subject: 'Recuperación de nombre de usuario',
      html: `<p>Tu nombre de usuario es: <strong>${usuario.nombre}</strong></p>`
    };

    await transporter.sendMail(mailOptions);
    res.json({ success: true, message: 'Se ha enviado tu nombre de usuario al correo' });
  } catch (error) {
    console.error('Error forgotUsername:', error);
    res.status(500).json({ success: false, message: 'Error interno del servidor' });
  }
};


// RECUPERAR CONTRASEÑA

exports.forgotPassword = async (req, res) => {
  try {
    const { email } = req.body;
    if (!email)
      return res.status(400).json({ success: false, message: 'Correo requerido' });

    const usuario = await Usuario.obtenerPorEmail(email);
    if (!usuario) {
      // Por seguridad, no revelar si el email existe o no
      return res.json({ success: true, message: 'Si el correo existe, se ha enviado un enlace de recuperación' });
    }

  const resetToken = crypto.randomBytes(32).toString('hex');
  const expiresAt = new Date(Date.now() + 3600000); // 1 hora
  await Usuario.actualizarToken(email, resetToken, expiresAt);

  // Generar una contraseña temporal sugerida para incluir en el correo.
  // No la aplicamos automáticamente al usuario por seguridad; el usuario
  // debe usarla en el formulario de restablecimiento o cambiarla luego.
  const suggestedPassword = crypto.randomBytes(6).toString('base64').replace(/\W/g, '').slice(0, 10);

    const resetUrl = `${process.env.FRONTEND_URL || ''}/reset-password/${encodeURIComponent(resetToken)}`;

    const mailOptions = {
      from: process.env.EMAIL_FROM || process.env.EMAIL_USER,
      to: email,
      subject: 'Recuperación de contraseña',
      // HTML con enlace y token explícito para que el usuario pueda copiar/pegar el token
      html: `
        <p>Has solicitado restablecer tu contraseña. Puedes usar el siguiente token para restablecerla manualmente:</p>
        <p><strong>Token:</strong> <code>${resetToken}</code></p>
        <p>Como ayuda, puedes usar esta contraseña temporal en el formulario de restablecimiento y luego cambiarla:</p>
        <p><strong>Nueva contraseña sugerida:</strong> <code>${suggestedPassword}</code></p>
        <p>También puedes hacer clic en el siguiente enlace para ir a la página de restablecimiento (expira en 1 hora):</p>
        <p><a href="${resetUrl}">Restablecer contraseña</a></p>
        <p>Si no solicitaste este cambio, ignora este correo.</p>
      `,
      // Texto plano para clientes que no renderizan HTML
      text: `Has solicitado restablecer tu contraseña. Token: ${resetToken}\n\nNueva contraseña sugerida: ${suggestedPassword}\n\nAccede al siguiente enlace para restablecer tu contraseña (expira en 1 hora): ${resetUrl}\n\nSi no solicitaste este cambio, ignora este correo.`
    };

    await transporter.sendMail(mailOptions);

    // Por defecto mantenemos una respuesta genérica por seguridad, pero permitimos
    // devolver el token en la respuesta cuando se activa la variable de entorno
    // RETURN_RESET_TOKEN=true (útil para desarrollo/testing).
    if (process.env.RETURN_RESET_TOKEN === 'true') {
      return res.json({ success: true, message: 'Se ha enviado el token de recuperación al correo', token: resetToken });
    }

    res.json({ success: true, message: 'Si el correo existe, se ha enviado un enlace de recuperación' });
  } catch (error) {
    console.error('Error forgotPassword:', error);
    res.status(500).json({ success: false, message: 'Error interno del servidor' });
  }
};


// RESTABLECER CONTRASEÑA

exports.resetPassword = async (req, res) => {
  try {
    const token = (req.body.token || req.query.token || '').trim();
    const { newPassword } = req.body;

    if (!token || !newPassword)
      return res.status(400).json({ success: false, message: 'Token y nueva contraseña son requeridos' });
    if (newPassword.length < 6)
      return res.status(400).json({ success: false, message: 'La contraseña debe tener al menos 6 caracteres' });

    const decodedToken = decodeURIComponent(token);
    const usuario = await Usuario.obtenerPorToken(decodedToken);
    if (!usuario)
      return res.status(400).json({ success: false, message: 'Token inválido o expirado' });

    await Usuario.actualizarPassword(usuario.id, newPassword);
    res.json({ success: true, message: 'Contraseña restablecida exitosamente' });
  } catch (error) {
    console.error('Error resetPassword:', error);
    res.status(500).json({ success: false, message: 'Error interno al restablecer la contraseña' });
  }
};


// VERIFICAR TOKEN (JWT o RECUPERACIÓN)

exports.verifyToken = async (req, res) => {
  try {
    const token = (req.params.token || req.body.token || '').trim();
    if (!token)
      return res.status(400).json({ success: false, message: 'No hay token para verificar' });

    console.log('🔹 Token recibido en verifyToken:', token);

    // 1️⃣ Intentar verificar como JWT (3 segmentos)
    if (token.split('.').length === 3) {
      try {
        const decoded = jwt.verify(token, config.jwtSecret);
        console.log('✅ Token JWT válido:', decoded);

        return res.json({
          success: true,
          message: 'Token válido (JWT)',
          email: decoded.email || null,
          userId: decoded.userId || null,
          rol: decoded.rol || null,
          exp: decoded.exp || null
        });
      } catch (err) {
        const msg = err.name === 'TokenExpiredError' ? 'Token expirado' : 'Token inválido';
        return res.status(400).json({ success: false, message: msg });
      }
    }

    // 2️⃣ Si no es JWT, probar como token de recuperación
    const decodedToken = decodeURIComponent(token);
    const usuario = await Usuario.obtenerPorToken(decodedToken);
    console.log('🔍 Usuario encontrado por token de recuperación:', usuario);

    if (!usuario)
      return res.status(400).json({ success: false, message: 'Token inválido o expirado' });

    res.json({
      success: true,
      message: 'Token de recuperación válido',
      email: usuario.email
    });
  } catch (error) {
    console.error('Error verifyToken:', error);
    res.status(500).json({ success: false, message: 'Error al verificar el token' });
  }
};
