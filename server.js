// IMPORTACIONES
const express = require('express');
const bodyParser = require('body-parser');
const fs = require('fs').promises;
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

// CONFIGURACIÓN INICIAL
const app = express();
const PORT = 3000;
const SECRET_KEY = 'clave_secreta';

// Archivos JSON
const tareasFile = path.join(__dirname, 'tareas.json');
const usuariosFile = path.join(__dirname, 'usuarios.json');

// Middleware para leer JSON
app.use(bodyParser.json());

// FUNCIONES DE ARCHIVOS
async function leerTareas() {
  const data = await fs.readFile(tareasFile, 'utf8');
  return JSON.parse(data);
}

async function escribirTareas(tareas) {
  await fs.writeFile(tareasFile, JSON.stringify(tareas, null, 2));
}

// MIDDLEWARE DE AUTENTICACIÓN
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).json({ error: 'Token requerido' });
  }

  const token = authHeader.split(' ')[1];

  try {
    jwt.verify(token, SECRET_KEY);
    next();
  } catch (error) {
    res.status(403).json({ error: 'Token inválido' });
  }
}

// RUTA DE PRUEBA
app.get('/', (req, res) => {
  res.send('API de tareas funcionando correctamente');
});


// AUTENTICACIÓN
// Registro
app.post('/register', async (req, res, next) => {
  try {
    const { usuario, password } = req.body;

    if (!usuario || !password) {
      return res.status(400).json({ error: 'Faltan datos' });
    }

    const data = await fs.readFile(usuariosFile, 'utf8');
    const usuarios = JSON.parse(data);

    if (usuarios.find(u => u.usuario === usuario)) {
      return res.status(400).json({ error: 'Usuario ya existe' });
    }

    const hash = await bcrypt.hash(password, 10);
    usuarios.push({ usuario, password: hash });

    await fs.writeFile(usuariosFile, JSON.stringify(usuarios, null, 2));
    res.json({ mensaje: 'Usuario registrado correctamente' });
  } catch (error) {
    next(error);
  }
});

// Login
app.post('/login', async (req, res, next) => {
  try {
    const { usuario, password } = req.body;

    const data = await fs.readFile(usuariosFile, 'utf8');
    const usuarios = JSON.parse(data);

    const user = usuarios.find(u => u.usuario === usuario);
    if (!user) {
      return res.status(401).json({ error: 'Credenciales incorrectas' });
    }

    const valido = await bcrypt.compare(password, user.password);
    if (!valido) {
      return res.status(401).json({ error: 'Credenciales incorrectas' });
    }

    const token = jwt.sign({ usuario }, SECRET_KEY, { expiresIn: '1h' });
    res.json({ token });
  } catch (error) {
    next(error);
  }
});

// Obtener tareas
app.get('/tareas', authMiddleware, async (req, res, next) => {
  try {
    const tareas = await leerTareas();
    res.json(tareas);
  } catch (error) {
    next(error);
  }
});

// Crear tarea
app.post('/tareas', authMiddleware, async (req, res, next) => {
  try {
    const { titulo, descripcion } = req.body;

    if (!titulo || !descripcion) {
      return res.status(400).json({ error: 'Faltan datos' });
    }

    const tareas = await leerTareas();
    const nuevaTarea = {
      id: Date.now(),
      titulo,
      descripcion
    };

    tareas.push(nuevaTarea);
    await escribirTareas(tareas);

    res.status(201).json(nuevaTarea);
  } catch (error) {
    next(error);
  }
});

// Actualizar tarea
app.put('/tareas/:id', authMiddleware, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const { titulo, descripcion } = req.body;

    const tareas = await leerTareas();
    const tarea = tareas.find(t => t.id === id);

    if (!tarea) {
      return res.status(404).json({ error: 'Tarea no encontrada' });
    }

    tarea.titulo = titulo || tarea.titulo;
    tarea.descripcion = descripcion || tarea.descripcion;

    await escribirTareas(tareas);
    res.json(tarea);
  } catch (error) {
    next(error);
  }
});

// Eliminar tarea
app.delete('/tareas/:id', authMiddleware, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const tareas = await leerTareas();

    const nuevasTareas = tareas.filter(t => t.id !== id);

    if (tareas.length === nuevasTareas.length) {
      return res.status(404).json({ error: 'Tarea no encontrada' });
    }

    await escribirTareas(nuevasTareas);
    res.json({ mensaje: 'Tarea eliminada correctamente' });
  } catch (error) {
    next(error);
  }
});


// MANEJO DE ERRORES GLOBAL

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Error interno del servidor' });
});


// INICIAR SERVIDOR

app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});
