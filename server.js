const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// ==========================================
// MIDDLEWARE
// ==========================================
app.use(cors({ origin: ['http://localhost:5173', 'http://localhost:5174'] }));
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

// Health / welcome route
app.get('/', (req, res) => {
    res.status(200).json({
        message: 'Express + MongoDB API is running',
        endpoints: ['/api/auth/register', '/api/auth/login', '/api/auth/me', '/api/users', '/api/projects', '/api/skills']
    });
});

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

    try {
        await mongoose.connect(mongoUri);
        console.log('MongoDB connected successfully!');

        const server = app.listen(PORT, () => {
            console.log(`Server is running on http://localhost:${PORT}`);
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
    } catch (error) {
        console.error('MongoDB connection error:', error.message);
        process.exit(1);
    }
};

startServer();
