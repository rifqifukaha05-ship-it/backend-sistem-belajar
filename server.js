// server.js
const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = process.env.PORT || 3000; // Render akan menentukan PORT-nya sendiri
const JWT_SECRET = process.env.JWT_SECRET || 'rahasia-sangat-penting'; // Gunakan secret yang aman

// Middleware
app.use(cors());
app.use(express.json());

// Path ke database, disesuaikan untuk lingkungan hosting
const dbPath = process.env.NODE_ENV === 'production' ? '/tmp/database.sqlite' : './sistem_belajar.db';

// Inisialisasi Database
const db = new sqlite3.Database(dbPath, sqlite3.OPEN_READWRITE | sqlite3.OPEN_CREATE, (err) => {
    if (err) {
        console.error("Error connecting to database:", err.message);
    } else {
        console.log('Connected to the SQLite database at', dbPath);
        // Buat tabel jika belum ada
        db.run(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('guru', 'siswa')))`);
        db.run(`CREATE TABLE IF NOT EXISTS tugas (id INTEGER PRIMARY KEY AUTOINCREMENT, id_guru INTEGER NOT NULL, judul TEXT NOT NULL, deskripsi TEXT, FOREIGN KEY (id_guru) REFERENCES users (id))`);
        db.run(`CREATE TABLE IF NOT EXISTS pengumpulan_tugas (id INTEGER PRIMARY KEY AUTOINCREMENT, id_tugas INTEGER NOT NULL, id_siswa INTEGER NOT NULL, isi_jawaban TEXT, nilai INTEGER, UNIQUE(id_tugas, id_siswa), FOREIGN KEY (id_tugas) REFERENCES tugas (id), FOREIGN KEY (id_siswa) REFERENCES users (id))`);
    }
});

// Middleware untuk verifikasi token JWT
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (token == null) return res.sendStatus(401);
    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.sendStatus(403);
        req.user = user;
        next();
    });
};

// --- ROUTES ---
// REGISTER
app.post('/register', async (req, res) => {
    const { username, password, role } = req.body;
    if (!username || !password || !role) return res.status(400).json({ error: 'Data tidak lengkap' });
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        db.run('INSERT INTO users (username, password, role) VALUES (?, ?, ?)', [username, hashedPassword, role], function(err) {
            if (err) return res.status(500).json({ error: 'Username sudah ada atau terjadi kesalahan' });
            res.status(201).json({ message: 'User berhasil dibuat' });
        });
    } catch (e) {
        res.status(500).json({ error: 'Kesalahan server' });
    }
});

// LOGIN
app.post('/login', async (req, res) => {
    const { username, password } = req.body;
    db.get('SELECT * FROM users WHERE username = ?', [username], async (err, user) => {
        if (err || !user) return res.status(400).json({ error: 'Username atau password salah' });
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ error: 'Username atau password salah' });
        const accessToken = jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: '1h' });
        res.json({ accessToken, user: { id: user.id, username: user.username, role: user.role } });
    });
});

// ROUTES GURU
app.post('/tugas', authenticateToken, (req, res) => {
    if (req.user.role !== 'guru') return res.sendStatus(403);
    const { judul, deskripsi } = req.body;
    db.run('INSERT INTO tugas (id_guru, judul, deskripsi) VALUES (?, ?, ?)', [req.user.id, judul, deskripsi], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.status(201).json({ message: 'Tugas berhasil dibuat' });
    });
});

app.get('/pengumpulan', authenticateToken, (req, res) => {
    if (req.user.role !== 'guru') return res.sendStatus(403);
    const sql = `SELECT pt.id, pt.isi_jawaban, pt.nilai, t.judul, u.username AS nama_siswa FROM pengumpulan_tugas pt JOIN tugas t ON pt.id_tugas = t.id JOIN users u ON pt.id_siswa = u.id WHERE t.id_guru = ?`;
    db.all(sql, [req.user.id], (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows);
    });
});

app.put('/pengumpulan/:id/nilai', authenticateToken, (req, res) => {
    if (req.user.role !== 'guru') return res.sendStatus(403);
    const { nilai } = req.body;
    const { id } = req.params;
    db.run('UPDATE pengumpulan_tugas SET nilai = ? WHERE id = ?', [nilai, id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        if (this.changes === 0) return res.status(404).json({ error: 'Data tidak ditemukan' });
        res.json({ message: 'Nilai berhasil diberikan' });
    });
});

// ROUTES SISWA
app.get('/tugas', authenticateToken, (req, res) => {
    db.all('SELECT id, judul, deskripsi FROM tugas', [], (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows);
    });
});

app.post('/pengumpulan', authenticateToken, (req, res) => {
    if (req.user.role !== 'siswa') return res.sendStatus(403);
    const { id_tugas, isi_jawaban } = req.body;
    db.run('INSERT INTO pengumpulan_tugas (id_tugas, id_siswa, isi_jawaban) VALUES (?, ?, ?)', [id_tugas, req.user.id, isi_jawaban], function(err) {
        if (err) {
            if (err.code === 'SQLITE_CONSTRAINT') return res.status(400).json({ error: 'Kamu sudah mengumpulkan tugas ini' });
            return res.status(500).json({ error: err.message });
        }
        res.status(201).json({ message: 'Tugas berhasil dikumpulkan' });
    });
});

// Jalankan server
app.listen(PORT, () => {
    console.log(`Server berjalan di port ${PORT}`);
});