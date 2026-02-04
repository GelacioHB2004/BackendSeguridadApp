// Librería para cifrar contraseñas (seguridad)
const bcrypt = require("bcrypt");

// Librería para generar tokens JWT (autenticación segura)
const jwt = require("jsonwebtoken");

// Middleware para validar datos de entrada (estándar + seguridad)
const { validationResult } = require("express-validator");

// Conexión a la base de datos MySQL
const db = require("../db");

/*
|--------------------------------------------------------------------------
| REGISTRO DE USUARIO
|--------------------------------------------------------------------------
| Aplica:
| - Validación de datos
| - Prevención de SQL Injection
| - Hash de contraseñas
*/
exports.register = async (req, res) => {

  // 1️⃣ Validación de campos desde express-validator
  // Evita datos vacíos o con formato incorrecto
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }

  // 2️⃣ Extracción de datos del cuerpo de la petición
  const { name, email, password } = req.body;

  try {
    // 3️⃣ Consulta parametrizada
    // Previene INYECCIÓN SQL usando placeholders (?)
    const [userExists] = await db.query(
      "SELECT id FROM users WHERE email = ?",
      [email]
    );

    // 4️⃣ Verificación de usuario duplicado
    // Control de lógica + seguridad
    if (userExists.length > 0) {
      return res.status(400).json({ message: "Usuario ya existe" });
    }

    // 5️⃣ Hash de contraseña
    // Nunca se guarda la contraseña en texto plano
    const hashedPassword = await bcrypt.hash(password, 10);

    // 6️⃣ Inserción segura en base de datos
    // Consulta parametrizada + contraseña cifrada
    await db.query(
      "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
      [name, email, hashedPassword]
    );

    // 7️⃣ Respuesta controlada
    res.json({ message: "Usuario registrado correctamente" });

  } catch (error) {
    // 8️⃣ Manejo de errores del servidor
    res.status(500).json({ message: "Error del servidor" });
  }
};

/*
|--------------------------------------------------------------------------
| LOGIN DE USUARIO
|--------------------------------------------------------------------------
| Aplica:
| - Autenticación segura
| - Comparación de hash
| - Uso de JWT
*/
exports.login = async (req, res) => {

  // 1️⃣ Datos enviados desde el frontend
  const { email, password } = req.body;

  try {
    // 2️⃣ Consulta parametrizada
    // Protege contra SQL Injection
    const [users] = await db.query(
      "SELECT * FROM users WHERE email = ?",
      [email]
    );

    // 3️⃣ Verificación de existencia de usuario
    if (users.length === 0) {
      return res.status(401).json({ message: "Credenciales incorrectas" });
    }

    const user = users[0];

    // 4️⃣ Comparación de contraseña con hash almacenado
    // Seguridad: bcrypt.compare evita ataques directos
    const validPassword = await bcrypt.compare(password, user.password);

    if (!validPassword) {
      return res.status(401).json({ message: "Credenciales incorrectas" });
    }

    // 5️⃣ Generación de token JWT
    // Contiene información mínima y expira en 1 hora
    const token = jwt.sign(
      { id: user.id, role: user.role },
      "SECRET_KEY",
      { expiresIn: "1h" }
    );

    // 6️⃣ Respuesta segura (no se envía contraseña)
    res.json({
      token,
      email: user.email,
      role: user.role,
    });

  } catch (error) {
    // 7️⃣ Manejo de errores controlado
    res.status(500).json({ message: "Error del servidor" });
  }
};
