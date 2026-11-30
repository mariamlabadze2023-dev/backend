const express = require('express');

const app = express();

const PORT = 3000;

// პირველი GET მეთოდი
app.get('/api/user', (req, res) => {
    res.status(200).json({
        name: 'Mariam',
        age: 15,
        profession: 'Student',
        interests: ['Programming', 'Marketing', 'Technology']
    });
});

// მეორე GET მეთოდი
app.get('/api/projects', (req, res) => {
    const projects = [
        {
            id: 1,
            name: 'Portfolio Website',
            technology: 'React'
        },
        {
            id: 2,
            name: 'Event Website',
            technology: 'HTML, CSS, JavaScript'
        },
        {
            id: 3,
            name: 'Express Backend',
            technology: 'Node.js, Express.js'
        }
    ];

    res.status(200).json(projects);
});

// მესამე GET მეთოდი
app.get('/api/about', (req, res) => {
    res.status(200).json({
        message: 'Welcome to my Express server!',
        version: '1.0.0',
        status: 'Running'
    });
});

// სერვერის გაშვება
app.listen(PORT, () => {
    console.log(`Server is running on http://localhost:${PORT}`);
});