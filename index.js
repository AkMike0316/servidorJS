// 1. IMPORTACIONES
require('dotenv').config();
const express = require('express');
const mysql = require('mysql2');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const app = express();

//NOTA: Los middlewares deben ir, por regla general, después de inicializar la aplicación
// (const app = express()) y antes de definir las rutas de tu API.
// 2. MIDDLEWARES GLOBALES (Aquí van siempre)
// Se ejecutan para TODAS las rutas
app.use(express.json()); // <--- Vital para leer JSON antes que lleguen a la ruta
app.use(express.urlencoded({ extended: true })); // Para formularios
// app.use(cors()); // Si usas la librería cors, iría aquí


// 3. MIDDLEWARES PERSONALIZADOS (Opcional)
// Por ejemplo, uno que imprima qué rutas visitan
app.use((req, res, next) => {
    console.log(`Petición recibida: ${req.method} en ${req.url}`);
    next(); // El next() es obligatorio para que la ejecución siga abajo
});

// Middleware para verificar JWT
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).send('Token requerido');

    jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
        if (err) return res.status(403).send('Token inválido');
        req.user = user;
        next();
    });
};



// 1. Configurar la conexión (Pool)
const pool = mysql.createPool({
    host: process.env.DB_HOST || 'localhost',      // O la IP de tu servidor
    user: process.env.DB_USER || 'root',           // Tu usuario de MySQL
    database: process.env.DB_NAME || 'nombre_de_tu_db',
    waitForConnections: true,
    connectionLimit: 30,
    queueLimit: 0//
});
/*

connectionLimit: 10 establece el número máximo de conexiones simultáneas que tu aplicación puede abrir
 hacia la base de datos MySQL.

¿Cómo funciona el "Pool" (Estanque) de conexiones?
Imagina que tu base de datos es un banco y las conexiones son las "ventanillas" de atención:

Sin Pool: Cada vez que un usuario pide algo, el servidor tiene que construir una ventanilla nueva, 
usarla y destruirla. Esto es muy lento y gasta mucha energía (recursos).

Con Pool (connectionLimit: 10): Tu servidor crea un grupo de 10 ventanillas permanentes que siempre 
están listas.

¿Qué sucede cuando hay tráfico?
Si hay 5 usuarios: Cada uno usa una de las 10 conexiones disponibles. Todo es rápido.

Si hay 10 usuarios: Todas las conexiones están ocupadas.

Si llega el usuario 11: Este usuario no recibe un error, sino que se pone en una "cola de espera".
En cuanto uno de los primeros 10 termine su consulta, la conexión se libera y se le entrega 
automáticamente al usuario 11.

--------------------------------------------------------------------------------

1. waitForConnections: true
Esta opción decide el comportamiento del servidor cuando todas las conexiones (las 10 que definiste) 
están ocupadas.

Si está en true (Recomendado): Cuando un nuevo usuario hace una petición y no hay conexiones libres,
el servidor lo pone en una cola de espera. En cuanto una conexión se libera, el servidor la toma
y atiende al siguiente en la fila.

Si está en false: Si no hay conexiones libres, el servidor lanza un error inmediatamente 
(Error: No connections available). El usuario vería un error en su pantalla en lugar de esperar 
unos milisegundos.
-------------------------------------------------------------------------------


2. queueLimit: 0
Esta opción define cuántas personas pueden estar en la fila de espera antes de que el servidor diga
"ya no acepto a nadie más".

El valor 0: Significa "sin límite". La fila puede crecer tanto como la memoria de tu servidor lo permita.
Es el valor por defecto y el más común para aplicaciones estándar.

Un valor como 50: Si ya hay 10 personas siendo atendidas (connectionLimit) y hay 50 personas esperando 
en la fila, la persona número 51 recibirá un error de inmediato.
*/

// Convertimos el pool para usar promesas (más moderno y limpio)
const promisePool = pool.promise();


app.get('/', (req, res) => {
    res.send('¡Servidor funcionando correctamente!');
});

// Ruta de login

app.post('/login', async (req, res) => {
    const { email, password } = req.body;

    // 1. Verificar que vengan los datos
    if (!email || !password) {
        return res.status(400).send('Email y contraseña son requeridos');
    }

    try {
        const [rows] = await promisePool.query("SELECT * FROM usuarios WHERE email = ?", [email]);

        // 2. Verificar si el usuario existe
        if (rows.length === 0) {
            return res.status(401).send('Credenciales incorrectas'); // Más seguro no decir "no existe"
        }

        const user = rows[0];

        // 3. Comparar contraseñas
        const isValid = await bcrypt.compare(password, user.password);
        if (!isValid) {
            return res.status(401).send('Credenciales incorrectas');
        }

        // 4. Generar Token
        const token = jwt.sign(
            { id: user.id, email: user.email },
            process.env.JWT_SECRET,
            { expiresIn: '1h' }
        );

        res.json({ token });

    } catch (error) {
        console.error("DETALLE DEL ERROR:", error); // Esto saldrá en tu terminal de VS Code
        res.status(500).send("Error interno del servidor");
    }
});


// Ruta de registro
app.post('/register', async (req, res) => {
    const { nombre, email, password } = req.body;
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const [result] = await promisePool.query("INSERT INTO usuarios (nombre, email, password) VALUES (?, ?, ?)", [nombre, email, hashedPassword]);
        res.status(201).json({ id: result.insertId, nombre, email });
    } catch (error) {
        console.error(error);
        res.status(500).send("Error al registrar usuario");
    }
});

//RUTAS (Endpoints)
// Aquí ya se puede usar req.body porque el middleware de arriba ya lo procesó
// Ruta de ejemplo para probar la conexión
app.get('/usuarios', authenticateToken, async (req, res) => {
    try {
        // Ejemplo de una consulta simple
        const [rows] = await promisePool.query("SELECT id, nombre, email FROM usuarios");
        res.json(rows);
    } catch (error) {
        console.error(error);
        res.status(500).send("Error en la base de datos");
    }
});

//methodo POST para agregar un usuario
app.post('/usuarios', async (req, res) => {
    const { nombre, email, password } = req.body;
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const [result] = await promisePool.query("INSERT INTO usuarios (nombre, email, password) VALUES (?, ?, ?)", [nombre, email, hashedPassword]);
        res.status(201).json({ id: result.insertId, nombre, email });
    } catch (error) {
        console.error(error);
        res.status(500).send("Error al agregar usuario");
    }
});

// Método PUT para actualizar un usuario
app.put('/usuarios/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { nombre, email, password } = req.body;
    try {
        let query = "UPDATE usuarios SET nombre = ?, email = ?";
        let params = [nombre, email];

        if (password) {
            const hashedPassword = await bcrypt.hash(password, 10);
            query += ", password = ?";
            params.push(hashedPassword);
        }

        query += " WHERE id = ?";
        params.push(id);

        const [result] = await promisePool.query(query, params);
        if (result.affectedRows === 0) return res.status(404).send('Usuario no encontrado');
        res.json({ message: 'Usuario actualizado' });
    } catch (error) {
        console.error(error);
        res.status(500).send("Error al actualizar usuario");
    }
});


// Iniciar el servidor
app.listen(3000, () => {
    console.log('Servidor en http://localhost:3000');
});