
const express = require('express');
const Joi = require('joi');
const bcrypt = require('bcrypt');
const dotenv = require('dotenv');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const winston = require('winston');

dotenv.config();

const app = express();
app.use(express.json());
app.get('/', (req, res) => {
    res.send('Secure Login System is Running Successfully!');
});

// 1. INPUT VALIDATION & SANITIZATION

const userSchema = Joi.object({
    email: Joi.string().trim().lowercase().email().required(),
    password: Joi.string().min(8).required()
});

// Temporary user storage
const users = [];

// 2. SECURE AUTHENTICATION WITH BCRYPT

const saltRounds = 12;

// Register API
app.post('/register', async (req, res, next) => {
    try {
        const { error, value } = userSchema.validate(req.body);

        if (error) {
            return res.status(400).json({
                error: error.details[0].message
            });
        }

        const { email, password } = value;

        if (users.find(user => user.email === email)) {
            return res.status(409).json({
                message: 'Email already registered'
            });
        }

        const hashedPassword = await bcrypt.hash(password, saltRounds);

        users.push({ email, password: hashedPassword });

        res.status(201).json({
            message: 'Registration successful'
        });

    } catch (err) {
        next(err);
    }
});

// Login API
app.post('/login', async (req, res, next) => {
    try {
        const { error, value } = userSchema.validate(req.body);

        if (error) {
            return res.status(400).json({
                error: error.details[0].message
            });
        }

        const { email, password } = value;

        const user = users.find(user => user.email === email);

        if (!user || !(await bcrypt.compare(password, user.password))) {
            return res.status(401).json({
                message: 'Invalid email or password'
            });
        }

        res.json({ message: 'Login successful' });

    } catch (err) {
        next(err);
    }
});

// 3. ENVIRONMENT VARIABLES & SECRETS

const port = process.env.PORT || 3000;
const dbUrl = process.env.DATABASE_URL;
const jwtSecret = process.env.JWT_SECRET;

// 4. SQL INJECTION PREVENTION
// Use parameterized queries with a real database connection.
// Example for PostgreSQL:
// const query = 'SELECT * FROM users WHERE id = $1';
// const result = await db.query(query, [userId]);

// 5. HTTPS & SECURITY HEADERS

app.use(helmet({
    contentSecurityPolicy: true,
    hsts: { maxAge: 31536000 },
    noSniff: true
}));

// 6. RATE LIMITING & DDOS PROTECTION

const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    message: 'Too many requests from this IP'
});

app.use(limiter);

// 7. DEPENDENCY SECURITY
// Run npm audit in the terminal, not in this file.

// 8. ERROR HANDLING & LOGGING

const logger = winston.createLogger({
    level: 'info',
    transports: [
        new winston.transports.Console()
    ]
});

app.use((err, req, res, next) => {
    logger.error(err.stack || err.message);

    const message = process.env.NODE_ENV === 'production'
        ? 'Internal server error'
        : err.message;

    res.status(500).json({ error: message });
});

// START SERVER

app.listen(port, () => {
    console.log(`Server running at http://localhost:${port}`);
});
