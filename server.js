const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// ==========================================
// MIDDLEWARE
// ==========================================
app.use(cors({ origin: 'http://localhost:5173' }));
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
        age: {
            type: Number,
            required: [true, 'Age is required'],
            min: [1, 'Age must be at least 1']
        },
        profession: {
            type: String,
            required: [true, 'Profession is required'],
            trim: true,
            minlength: [1, 'Profession cannot be empty']
        }
    },
    { timestamps: true }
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

// Registers full CRUD routes (GET all, GET by ID, POST, PUT, PATCH, DELETE) for a model
const registerCrudRoutes = (basePath, Model, resourceName, allowedFields) => {
    // GET all documents
    app.get(
        basePath,
        asyncHandler(async (req, res) => {
            const items = await Model.find();
            res.status(200).json(items);
        })
    );

    // GET a single document by ID
    app.get(
        `${basePath}/:id`,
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
        asyncHandler(async (req, res) => {
            if (!isPlainObject(req.body)) {
                return res.status(400).json({ message: 'Request body must be a JSON object' });
            }

            const data = pickAllowedFields(req.body, allowedFields);
            const newItem = await Model.create(data);
            res.status(201).json(newItem);
        })
    );

    // PUT - full replacement of an existing document
    app.put(
        `${basePath}/:id`,
        asyncHandler(async (req, res) => {
            if (!checkId(req.params.id, res)) return;

            if (!isPlainObject(req.body)) {
                return res.status(400).json({ message: 'Request body must be a JSON object' });
            }

            const data = pickAllowedFields(req.body, allowedFields);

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
        asyncHandler(async (req, res) => {
            if (!checkId(req.params.id, res)) return;

            if (!isPlainObject(req.body)) {
                return res.status(400).json({ message: 'Request body must be a JSON object' });
            }

            const updates = pickAllowedFields(req.body, allowedFields);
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
        endpoints: ['/api/users', '/api/projects', '/api/skills']
    });
});

// Register CRUD routes for all 3 resources
registerCrudRoutes('/api/users', User, 'User', ['name', 'age', 'profession']);
registerCrudRoutes('/api/projects', Project, 'Project', ['name', 'technology']);
registerCrudRoutes('/api/skills', Skill, 'Skill', ['name', 'level']);

// ==========================================
// ERROR HANDLING
// ==========================================

// 404 handler for unknown routes
app.use((req, res) => {
    res.status(404).json({ message: `Route ${req.method} ${req.originalUrl} not found` });
});

// Global error handler
app.use((error, req, res, next) => {
    // Invalid JSON payload sent to express.json()
    if (error instanceof SyntaxError && error.status === 400 && 'body' in error) {
        return res.status(400).json({ message: 'Invalid JSON format in request body' });
    }

    // Mongoose schema validation errors
    if (error.name === 'ValidationError') {
        const errors = Object.values(error.errors).map((err) => err.message);
        return res.status(400).json({
            message: 'Validation failed',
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

    if (!mongoUri) {
        console.error('Error: MONGO_URI is missing in your .env file.');
        process.exit(1);
    }

    try {
        await mongoose.connect(mongoUri);
        console.log('MongoDB connected successfully!');

        app.listen(PORT, () => {
            console.log(`Server is running on http://localhost:${PORT}`);
        });
    } catch (error) {
        console.error('MongoDB connection error:', error.message);
        process.exit(1);
    }
};

startServer();
