const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { GoogleGenAI } = require('@google/genai');
require('dotenv').config();

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const GEMINI_MODEL = process.env.GEMINI_MODEL || 'gemini-3.5-flash-lite';

const DEFAULT_DEV_ORIGINS = [
    'http://localhost:5173',
    'http://localhost:5174',
    'http://127.0.0.1:5173',
    'http://127.0.0.1:5174'
];

const getAllowedOrigins = () => {
    const envOrigins = [process.env.CORS_ORIGINS, process.env.CLIENT_URL]
        .filter(Boolean)
        .join(',')
        .split(',')
        .map((origin) => origin.trim().replace(/\/+$/, ''))
        .filter(Boolean);

    const devOrigins =
        process.env.NODE_ENV === 'production'
            ? []
            : DEFAULT_DEV_ORIGINS;

    const combined = [...new Set([...envOrigins, ...devOrigins])];
    return combined.length > 0 ? combined : DEFAULT_DEV_ORIGINS;
};

// ==========================================
// MIDDLEWARE
// ==========================================
app.use(
    cors({
        origin: (origin, callback) => {
            if (!origin) {
                return callback(null, true);
            }

            const normalizedOrigin = origin.trim().replace(/\/+$/, '');
            const allowedOrigins = getAllowedOrigins();

            if (allowedOrigins.includes(normalizedOrigin)) {
                return callback(null, true);
            }

            return callback(null, false);
        }
    })
);
app.use(express.json());

// ==========================================
// MODELS (MongoDB Collections via Mongoose)
// ==========================================

// User Schema & Model
const userSchema = new mongoose.Schema(
    {
        name: {
            type: String,
            required: [true, 'Name is required'],
            trim: true,
            minlength: [1, 'Name cannot be empty']
        },
        email: {
            type: String,
            trim: true,
            lowercase: true,
            unique: true,
            sparse: true,
            match: [EMAIL_REGEX, 'Please provide a valid email address']
        },
        password: {
            type: String,
            select: false,
            minlength: [6, 'Password must be at least 6 characters']
        },
        age: {
            type: Number,
            min: [1, 'Age must be at least 1']
        },
        profession: {
            type: String,
            trim: true
        }
    },
    {
        timestamps: true,
        toJSON: {
            transform: (doc, ret) => {
                delete ret.password;
                return ret;
            }
        },
        toObject: {
            transform: (doc, ret) => {
                delete ret.password;
                return ret;
            }
        }
    }
);

const User = mongoose.model('User', userSchema);

// Project Schema & Model
const projectSchema = new mongoose.Schema(
    {
        name: {
            type: String,
            required: [true, 'Project name is required'],
            trim: true,
            minlength: [1, 'Project name cannot be empty']
        },
        technology: {
            type: String,
            required: [true, 'Technology is required'],
            trim: true,
            minlength: [1, 'Technology cannot be empty']
        }
    },
    { timestamps: true }
);

const Project = mongoose.model('Project', projectSchema);

// Skill Schema & Model
const skillSchema = new mongoose.Schema(
    {
        name: {
            type: String,
            required: [true, 'Skill name is required'],
            trim: true,
            minlength: [1, 'Skill name cannot be empty']
        },
        level: {
            type: String,
            required: [true, 'Skill level is required'],
            trim: true,
            minlength: [1, 'Skill level cannot be empty']
        }
    },
    { timestamps: true }
);

const Skill = mongoose.model('Skill', skillSchema);

// Todo Schema & Model
const todoSchema = new mongoose.Schema(
    {
        title: {
            type: String,
            required: [true, 'Task title is required'],
            trim: true,
            minlength: [1, 'Task title cannot be empty'],
            maxlength: [200, 'Task title must be 200 characters or fewer']
        },
        description: {
            type: String,
            default: '',
            trim: true
        },
        completed: {
            type: Boolean,
            default: false
        }
    },
    { timestamps: true }
);

const Todo = mongoose.model('Todo', todoSchema);

// ==========================================
// HELPER FUNCTIONS
// ==========================================

// Wraps async route handlers so any thrown error goes to the global error handler
const asyncHandler = (fn) => (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
};

// Validates that :id is a valid MongoDB ObjectId before querying
const checkId = (id, res) => {
    if (!mongoose.isValidObjectId(id)) {
        res.status(400).json({ message: 'Invalid ID format' });
        return false;
    }
    return true;
};

// Ensures request body is a plain JSON object (not missing, null, or an array)
const isPlainObject = (value) => {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
};

// Copies only the allowed schema fields from req.body
const pickAllowedFields = (body, allowedFields) => {
    const filtered = {};
    for (const field of allowedFields) {
        if (Object.prototype.hasOwnProperty.call(body, field)) {
            filtered[field] = body[field];
        }
    }
    return filtered;
};

// Formats a safe user object without password hash
const formatSafeUser = (user) => ({
    _id: user._id,
    name: user.name,
    email: user.email,
    age: user.age,
    profession: user.profession,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt
});

// ==========================================
// JWT AUTHENTICATION MIDDLEWARE
// ==========================================
const authMiddleware = asyncHandler(async (req, res, next) => {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({
            message: 'Access denied. Authorization token is required.'
        });
    }

    const token = authHeader.split(' ')[1];
    if (!token) {
        return res.status(401).json({
            message: 'Access denied. Authorization token is required.'
        });
    }

    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const user = await User.findById(decoded.id);

        if (!user) {
            return res.status(401).json({
                message: 'User belonging to this token no longer exists.'
            });
        }

        req.user = user;
        next();
    } catch (error) {
        if (error.name === 'TokenExpiredError') {
            return res.status(401).json({
                message: 'Token has expired. Please log in again.'
            });
        }
        return res.status(401).json({
            message: 'Invalid token.'
        });
    }
});

// ==========================================
// AUTHENTICATION ROUTES (PUBLIC + /me)
// ==========================================

// POST /api/auth/register - Register a new user with bcrypt password hashing
app.post(
    '/api/auth/register',
    asyncHandler(async (req, res) => {
        if (!isPlainObject(req.body)) {
            return res.status(400).json({ message: 'Request body must be a JSON object' });
        }

        const { name, email, password, age, profession } = req.body;

        if (typeof name !== 'string' || !name.trim()) {
            return res.status(400).json({ message: 'Full name is required' });
        }

        if (typeof email !== 'string' || !EMAIL_REGEX.test(email.trim())) {
            return res.status(400).json({ message: 'Please provide a valid email address' });
        }

        if (typeof password !== 'string' || password.length < 6) {
            return res.status(400).json({ message: 'Password must be at least 6 characters' });
        }

        const normalizedEmail = email.trim().toLowerCase();

        const existingUser = await User.findOne({ email: normalizedEmail });
        if (existingUser) {
            return res.status(409).json({ message: 'User with this email already exists' });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        const newUserData = {
            name: name.trim(),
            email: normalizedEmail,
            password: hashedPassword
        };

        if (age !== undefined && age !== '') {
            newUserData.age = age;
        }
        if (typeof profession === 'string' && profession.trim()) {
            newUserData.profession = profession.trim();
        }

        const createdUser = await User.create(newUserData);

        res.status(201).json({
            message: 'User registered successfully',
            user: formatSafeUser(createdUser)
        });
    })
);

// POST /api/auth/login - Authenticate user and return JWT token
app.post(
    '/api/auth/login',
    asyncHandler(async (req, res) => {
        if (!isPlainObject(req.body)) {
            return res.status(400).json({ message: 'Request body must be a JSON object' });
        }

        const { email, password } = req.body;

        if (typeof email !== 'string' || !email.trim() || typeof password !== 'string' || !password) {
            return res.status(400).json({ message: 'Email and password are required' });
        }

        const normalizedEmail = email.trim().toLowerCase();
        const user = await User.findOne({ email: normalizedEmail }).select('+password');

        if (!user || !user.password) {
            return res.status(401).json({ message: 'Invalid email or password' });
        }

        const isPasswordValid = await bcrypt.compare(password, user.password);
        if (!isPasswordValid) {
            return res.status(401).json({ message: 'Invalid email or password' });
        }

        const token = jwt.sign(
            { id: user._id },
            process.env.JWT_SECRET,
            { expiresIn: '1d' }
        );

        res.status(200).json({
            message: 'Login successful',
            token,
            user: formatSafeUser(user)
        });
    })
);

// GET /api/auth/me - Get currently authenticated user profile
app.get(
    '/api/auth/me',
    authMiddleware,
    asyncHandler(async (req, res) => {
        res.status(200).json({ user: formatSafeUser(req.user) });
    })
);

// ==========================================
// CRUD ROUTE FACTORY
// ==========================================

// Registers full CRUD routes (GET all, GET by ID, POST, PUT, PATCH, DELETE) for a model
// options.protectRead: protects GET endpoints; options.protectWrite: protects POST/PUT/PATCH/DELETE
const registerCrudRoutes = (
    basePath,
    Model,
    resourceName,
    allowedFields,
    { protectRead = false, protectWrite = false, hashPassword = false } = {}
) => {
    const readMiddleware = protectRead ? [authMiddleware] : [];
    const writeMiddleware = protectWrite ? [authMiddleware] : [];

    // Hash password if included in User write payloads
    const prepareData = async (data) => {
        if (hashPassword && typeof data.password === 'string' && data.password.length > 0) {
            if (data.password.length < 6) {
                const err = new Error('Password must be at least 6 characters');
                err.statusCode = 400;
                throw err;
            }
            data.password = await bcrypt.hash(data.password, 10);
        }
        return data;
    };

    // GET all documents
    app.get(
        basePath,
        ...readMiddleware,
        asyncHandler(async (req, res) => {
            const items = await Model.find();
            res.status(200).json(items);
        })
    );

    // GET a single document by ID
    app.get(
        `${basePath}/:id`,
        ...readMiddleware,
        asyncHandler(async (req, res) => {
            if (!checkId(req.params.id, res)) return;

            const item = await Model.findById(req.params.id);
            if (!item) {
                return res.status(404).json({ message: `${resourceName} not found` });
            }

            res.status(200).json(item);
        })
    );

    // POST - create a new document
    app.post(
        basePath,
        ...writeMiddleware,
        asyncHandler(async (req, res) => {
            if (!isPlainObject(req.body)) {
                return res.status(400).json({ message: 'Request body must be a JSON object' });
            }

            const data = await prepareData(pickAllowedFields(req.body, allowedFields));
            const newItem = await Model.create(data);
            res.status(201).json(newItem);
        })
    );

    // PUT - full replacement of an existing document
    app.put(
        `${basePath}/:id`,
        ...writeMiddleware,
        asyncHandler(async (req, res) => {
            if (!checkId(req.params.id, res)) return;

            if (!isPlainObject(req.body)) {
                return res.status(400).json({ message: 'Request body must be a JSON object' });
            }

            const data = await prepareData(pickAllowedFields(req.body, allowedFields));

            // Validate full document (including required fields) before replacing in MongoDB
            await new Model(data).validate();

            const updatedItem = await Model.findOneAndReplace(
                { _id: req.params.id },
                data,
                { returnDocument: 'after', runValidators: true }
            );

            if (!updatedItem) {
                return res.status(404).json({ message: `${resourceName} not found` });
            }

            res.status(200).json(updatedItem);
        })
    );

    // PATCH - partial update of an existing document
    app.patch(
        `${basePath}/:id`,
        ...writeMiddleware,
        asyncHandler(async (req, res) => {
            if (!checkId(req.params.id, res)) return;

            if (!isPlainObject(req.body)) {
                return res.status(400).json({ message: 'Request body must be a JSON object' });
            }

            const updates = await prepareData(pickAllowedFields(req.body, allowedFields));
            if (Object.keys(updates).length === 0) {
                return res.status(400).json({
                    message: `At least one valid field is required (${allowedFields.join(', ')})`
                });
            }

            const updatedItem = await Model.findByIdAndUpdate(
                req.params.id,
                { $set: updates },
                { returnDocument: 'after', runValidators: true }
            );

            if (!updatedItem) {
                return res.status(404).json({ message: `${resourceName} not found` });
            }

            res.status(200).json(updatedItem);
        })
    );

    // DELETE - remove a document by ID
    app.delete(
        `${basePath}/:id`,
        ...writeMiddleware,
        asyncHandler(async (req, res) => {
            if (!checkId(req.params.id, res)) return;

            const deletedItem = await Model.findByIdAndDelete(req.params.id);
            if (!deletedItem) {
                return res.status(404).json({ message: `${resourceName} not found` });
            }

            res.status(200).json({ message: `${resourceName} deleted successfully` });
        })
    );
};

// ==========================================
// ROUTES
// ==========================================

// Health / welcome routes
app.get('/', (req, res) => {
    res.status(200).json({
        message: 'Express + MongoDB API is running',
        status: 'ok',
        endpoints: [
            '/health',
            '/api/auth/register',
            '/api/auth/login',
            '/api/auth/me',
            '/api/users',
            '/api/projects',
            '/api/skills',
            '/api/todos',
            '/api/ai/ask'
        ]
    });
});

app.get('/health', (req, res) => {
    const dbConnected = mongoose.connection.readyState === 1;
    res.status(dbConnected ? 200 : 503).json({
        status: dbConnected ? 'ok' : 'degraded',
        database: dbConnected ? 'connected' : 'disconnected',
        uptime: Math.floor(process.uptime()),
        timestamp: new Date().toISOString()
    });
});

// ==========================================
// GOOGLE GEMINI AI HELPER & ENDPOINTS
// ==========================================
const generateGeminiText = async (contents, systemInstruction) => {
    const geminiApiKey = (process.env.GEMINI_API_KEY || '').trim();
    if (!geminiApiKey) {
        const err = new Error('Gemini AI is not configured on the server yet (missing GEMINI_API_KEY).');
        err.statusCode = 503;
        throw err;
    }

    if (!/^[\x21-\x7E]+$/.test(geminiApiKey)) {
        const err = new Error('GEMINI_API_KEY format is invalid. Please paste a valid Google AI Studio API key.');
        err.statusCode = 502;
        throw err;
    }

    try {
        const ai = new GoogleGenAI({ apiKey: geminiApiKey });
        const response = await ai.models.generateContent({
            model: GEMINI_MODEL,
            contents,
            ...(systemInstruction ? { config: { systemInstruction } } : {})
        });

        const text = (response.text || '').trim();
        if (!text) {
            const err = new Error('Gemini AI returned an empty response. Please try again.');
            err.statusCode = 502;
            throw err;
        }

        return text;
    } catch (error) {
        if (error.statusCode) {
            throw error;
        }

        console.error('Gemini API error:', error?.status || error?.message || 'Unknown error');

        if (error?.status === 429) {
            const err = new Error('Gemini API rate limit reached. Please wait a moment and try again.');
            err.statusCode = 429;
            throw err;
        }

        if (error?.status === 400 || error?.status === 401 || error?.status === 403) {
            const err = new Error('Gemini API rejected the request. Please verify GEMINI_API_KEY configuration.');
            err.statusCode = 502;
            throw err;
        }

        const err = new Error('Failed to get a response from Gemini AI. Please try again later.');
        err.statusCode = 502;
        throw err;
    }
};

app.post(
    '/api/ai/ask',
    asyncHandler(async (req, res) => {
        if (!isPlainObject(req.body)) {
            return res.status(400).json({ message: 'Request body must be a JSON object' });
        }

        const { prompt } = req.body;
        if (typeof prompt !== 'string' || !prompt.trim()) {
            return res.status(400).json({ message: 'Please enter a question or prompt.' });
        }

        const cleanPrompt = prompt.trim();
        if (cleanPrompt.length > 1000) {
            return res.status(400).json({ message: 'Prompt must be 1000 characters or fewer.' });
        }

        let dbProjectsText = '';
        let dbSkillsText = '';
        try {
            const [projects, skills] = await Promise.all([
                Project.find().limit(10).lean(),
                Skill.find().limit(15).lean()
            ]);
            if (projects.length > 0) {
                dbProjectsText = projects.map((p) => `${p.name} (${p.technology})`).join(', ');
            }
            if (skills.length > 0) {
                dbSkillsText = skills.map((s) => `${s.name} (${s.level})`).join(', ');
            }
        } catch {
            // Proceed with core portfolio profile if DB context lookup fails
        }

        const systemInstruction = [
            'You are a friendly, concise AI Portfolio Assistant for Mariam Labadze, a student & aspiring full-stack web developer.',
            'Core portfolio details: Mariam is interested in technology, marketing, communication, and web development.',
            'Featured projects: My Portfolio (React, Vite, CSS), To-Do List (React, JavaScript, CSS), Nato & Chokhos (HTML, CSS, JavaScript).',
            'Application stack: React + Vite + Axios + React Router on the front end; Node.js + Express + MongoDB Atlas + Mongoose + bcrypt + JWT + Google Gemini API on the back end.',
            dbProjectsText ? `Database projects: ${dbProjectsText}.` : '',
            dbSkillsText ? `Database skills: ${dbSkillsText}.` : '',
            'Keep answers helpful, accurate, and concise (2-5 sentences unless asked for more detail).'
        ]
            .filter(Boolean)
            .join(' ');

        const answer = await generateGeminiText(cleanPrompt, systemInstruction);

        res.status(200).json({
            answer,
            model: GEMINI_MODEL
        });
    })
);

// ==========================================
// TODOS CRUD + GEMINI DESCRIPTION GENERATOR
// ==========================================
const buildTodoDescriptionPrompt = (title) =>
    `Write a concise, helpful 1-2 sentence action description for this to-do task in the same language as the title. Return only the description without extra labels.\n\nTask title: ${title}`;

// GET all todos (newest first)
app.get(
    '/api/todos',
    asyncHandler(async (req, res) => {
        const todos = await Todo.find().sort({ createdAt: -1 });
        res.status(200).json(todos);
    })
);

// GET single todo by ID
app.get(
    '/api/todos/:id',
    asyncHandler(async (req, res) => {
        if (!checkId(req.params.id, res)) return;

        const todo = await Todo.findById(req.params.id);
        if (!todo) {
            return res.status(404).json({ message: 'Todo not found' });
        }

        res.status(200).json(todo);
    })
);

// POST create todo (auto-generates description via Gemini when useAI !== false and description is omitted)
app.post(
    '/api/todos',
    asyncHandler(async (req, res) => {
        if (!isPlainObject(req.body)) {
            return res.status(400).json({ message: 'Request body must be a JSON object' });
        }

        const { title, description, completed, useAI } = req.body;
        if (typeof title !== 'string' || !title.trim()) {
            return res.status(400).json({ message: 'Task title is required' });
        }

        const cleanTitle = title.trim();
        let finalDescription = '';

        if (typeof description === 'string' && description.trim()) {
            finalDescription = description.trim();
        } else if (useAI !== false) {
            finalDescription = await generateGeminiText(buildTodoDescriptionPrompt(cleanTitle));
        }

        const newTodo = await Todo.create({
            title: cleanTitle,
            description: finalDescription,
            completed: typeof completed === 'boolean' ? completed : false
        });

        res.status(201).json(newTodo);
    })
);

// POST generate/update AI description for an existing todo
app.post(
    '/api/todos/:id/ai-describe',
    asyncHandler(async (req, res) => {
        if (!checkId(req.params.id, res)) return;

        const todo = await Todo.findById(req.params.id);
        if (!todo) {
            return res.status(404).json({ message: 'Todo not found' });
        }

        const generatedDescription = await generateGeminiText(
            buildTodoDescriptionPrompt(todo.title)
        );
        todo.description = generatedDescription;
        await todo.save();

        res.status(200).json(todo);
    })
);

// PUT full replacement of a todo
app.put(
    '/api/todos/:id',
    asyncHandler(async (req, res) => {
        if (!checkId(req.params.id, res)) return;

        if (!isPlainObject(req.body)) {
            return res.status(400).json({ message: 'Request body must be a JSON object' });
        }

        const data = pickAllowedFields(req.body, ['title', 'description', 'completed']);
        await new Todo(data).validate();

        const updatedTodo = await Todo.findOneAndReplace(
            { _id: req.params.id },
            data,
            { returnDocument: 'after', runValidators: true }
        );

        if (!updatedTodo) {
            return res.status(404).json({ message: 'Todo not found' });
        }

        res.status(200).json(updatedTodo);
    })
);

// PATCH partial update of a todo (e.g. toggle completed or edit title/description)
app.patch(
    '/api/todos/:id',
    asyncHandler(async (req, res) => {
        if (!checkId(req.params.id, res)) return;

        if (!isPlainObject(req.body)) {
            return res.status(400).json({ message: 'Request body must be a JSON object' });
        }

        const updates = pickAllowedFields(req.body, ['title', 'description', 'completed']);
        if (Object.keys(updates).length === 0) {
            return res.status(400).json({
                message: 'At least one valid field is required (title, description, completed)'
            });
        }

        const updatedTodo = await Todo.findByIdAndUpdate(
            req.params.id,
            { $set: updates },
            { returnDocument: 'after', runValidators: true }
        );

        if (!updatedTodo) {
            return res.status(404).json({ message: 'Todo not found' });
        }

        res.status(200).json(updatedTodo);
    })
);

// DELETE remove a todo by ID
app.delete(
    '/api/todos/:id',
    asyncHandler(async (req, res) => {
        if (!checkId(req.params.id, res)) return;

        const deletedTodo = await Todo.findByIdAndDelete(req.params.id);
        if (!deletedTodo) {
            return res.status(404).json({ message: 'Todo not found' });
        }

        res.status(200).json({
            message: 'Todo deleted successfully',
            todo: deletedTodo
        });
    })
);

// Users API: protected for both read and write operations
registerCrudRoutes(
    '/api/users',
    User,
    'User',
    ['name', 'email', 'password', 'age', 'profession'],
    { protectRead: true, protectWrite: true, hashPassword: true }
);

// Projects & Skills API: public GET for portfolio showcase, protected write operations
registerCrudRoutes(
    '/api/projects',
    Project,
    'Project',
    ['name', 'technology'],
    { protectRead: false, protectWrite: true }
);

registerCrudRoutes(
    '/api/skills',
    Skill,
    'Skill',
    ['name', 'level'],
    { protectRead: false, protectWrite: true }
);

// ==========================================
// ERROR HANDLING
// ==========================================

// 404 handler for unknown routes
app.use((req, res) => {
    res.status(404).json({ message: `Route ${req.method} ${req.originalUrl} not found` });
});

// Global error handler
app.use((error, req, res, next) => {
    // Custom validation status error
    if (error.statusCode) {
        return res.status(error.statusCode).json({ message: error.message });
    }

    // Invalid JSON payload sent to express.json()
    if (error instanceof SyntaxError && error.status === 400 && 'body' in error) {
        return res.status(400).json({ message: 'Invalid JSON format in request body' });
    }

    // MongoDB duplicate key error (e.g. unique email)
    if (error.code === 11000) {
        return res.status(409).json({ message: 'A record with this value already exists' });
    }

    // Mongoose schema validation errors
    if (error.name === 'ValidationError') {
        const errors = Object.values(error.errors).map((err) => err.message);
        return res.status(400).json({
            message: errors[0] || 'Validation failed',
            errors
        });
    }

    // Mongoose cast errors (e.g. invalid number or ObjectId)
    if (error.name === 'CastError') {
        return res.status(400).json({
            message: `Invalid value for ${error.path}`
        });
    }

    console.error('Unexpected error:', error);
    res.status(500).json({ message: 'Internal server error' });
});

// ==========================================
// DATABASE CONNECTION & SERVER STARTUP
// ==========================================
const startServer = async () => {
    const mongoUri = process.env.MONGO_URI;
    const jwtSecret = process.env.JWT_SECRET;

    if (!mongoUri) {
        console.error('Error: MONGO_URI is missing in your .env file.');
        process.exit(1);
    }

    if (!jwtSecret) {
        console.error('Error: JWT_SECRET is missing in your .env file.');
        process.exit(1);
    }

    if (!process.env.GEMINI_API_KEY) {
        console.warn('Warning: GEMINI_API_KEY is missing. AI endpoints will return 503 until configured.');
    }

    try {
        console.log('Connecting to MongoDB...');
        await mongoose.connect(mongoUri, {
            serverSelectionTimeoutMS: 15000
        });
        console.log('MongoDB connected successfully!');

        const server = app.listen(PORT, HOST, () => {
            console.log(`Server is running on http://${HOST}:${PORT}`);
            console.log(`Allowed CORS origins: ${getAllowedOrigins().join(', ')}`);
        });

        server.on('error', async (error) => {
            if (error.code === 'EADDRINUSE') {
                console.error(`Error: Port ${PORT} is already in use. Stop the existing server first.`);
            } else {
                console.error('Server error:', error.message);
            }
            await mongoose.connection.close();
            process.exit(1);
        });

        const shutdown = (signal) => {
            console.log(`Received ${signal}. Shutting down gracefully...`);
            server.close(async () => {
                await mongoose.connection.close();
                process.exit(0);
            });
        };

        process.once('SIGTERM', () => shutdown('SIGTERM'));
        process.once('SIGINT', () => shutdown('SIGINT'));
    } catch (error) {
        console.error('MongoDB connection error:', error.message);
        process.exit(1);
    }
};

startServer();
