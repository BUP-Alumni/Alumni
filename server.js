require('dotenv').config();
const express = require('express');
const mysql = require('mysql2/promise');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const nodemailer = require('nodemailer'); // Added for email sending
const crypto = require('crypto'); // Added for generating secure tokens

const app = express();
const port = 3000;

const JWT_SECRET = process.env.JWT_SECRET || 'your_super_secret_jwt_key_please_change_this_in_production!';
console.log('JWT_SECRET initialized:', JWT_SECRET ? 'true' : 'false');

// Middleware - Always place JSON/URL-encoded parsers and CORS at the top
app.use(express.json()); 
app.use(express.urlencoded({ extended: true })); 
app.use(cors({ origin: 'http://127.0.0.1:5500' }));

// MySQL Connection Pool Configuration
const pool = mysql.createPool({
    host: 'localhost',
    user: 'root', 
    password: 'root', 
    database: 'bup_alumni_db',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

// Test MySQL connection when the server starts
pool.getConnection()
    .then(connection => {
        console.log('Successfully connected to MySQL database!');
        connection.release();
    })
    .catch(err => {
        console.error('Error connecting to MySQL database:', err.message);
        console.error('Please check your MySQL server status and connection credentials in server.js.');
    });

// Global error handlers to catch unhandled promise rejections and exceptions
process.on('uncaughtException', (error) => {
    console.error('Uncaught Exception:', error);
});

process.on('unhandledRejection', (reason, promise) => {
    console.error('Unhandled Rejection at:', promise, 'reason:', reason);
});

// --- Authentication Middleware ---
const authenticateToken = (req, res, next) => {
    console.log('authenticateToken hit for URL:', req.originalUrl);
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (token == null) {
        console.log('No token provided.');
        return res.status(401).json({ message: 'Access Denied: No token provided.' });
    }

    jwt.verify(token, JWT_SECRET, (err, user) => {
        console.log('jwt.verify callback executed.');
        if (err) {
            console.error('JWT Verification Error:', err.message);
            if (err.name === 'JsonWebTokenError' && err.message === 'invalid signature') {
                console.error('Possible JWT_SECRET mismatch or corrupted token.');
            } else if (err.name === 'TokenExpiredError') {
                console.error('Token has expired.');
            }
            return res.status(403).json({ message: 'Access Denied: Invalid or expired token.' });
        }
        req.user = user;
        console.log('Decoded JWT user alumni_id (req.user.alumni_id):', req.user.alumni_id);
        console.log('Decoded JWT user role (req.user.role):', req.user.role);
        next();
    });
};

// Middleware to check if the user is an 'alumni'
const authorizeAlumni = (req, res, next) => {
    if (req.user.role !== 'Alumni') {
        return res.status(403).json({ message: 'Access Denied: Only alumni can perform this action.' });
    }
    next();
};

// --- ALL Your API Routes Go HERE (Before static file serving) ---

// Example API Endpoint: Get all alumni (dummy data for now, replace with DB fetch later if needed)
app.get('/api/alumni', async (req, res) => {
    try {
        const dummyAlumni = [
            { alumni_id: 1, name: 'John Doe', department: 'CSE', batch: '2010', location: 'Dhaka', photo_url: 'Resources/default_profile.jpg' },
            { alumni_id: 2, name: 'Jane Smith', department: 'EEE', batch: '2012', location: 'Chittagong', photo_url: 'Resources/default_profile.jpg' }
        ];
        res.json(dummyAlumni);
    } catch (err) {
        console.error('Error fetching dummy alumni:', err);
        res.status(500).send('Server Error');
    }
});

// --- User Signup Endpoint ---
app.post('/api/signup', async (req, res) => {
    console.log('Received signup request:', req.body);
    const {
        name,
        department,
        batch,
        address,
        religion,
        bloodgroup,
        gender,
        bupid,
        role,
        facebook,
        instagram,
        linkedin,
        email,
        phone,
        password
    } = req.body;

    if (!name || !department || !batch || !religion || !bloodgroup || !gender || !bupid || !role || !email || !password) {
        console.log('Missing required fields:', { name, department, batch, religion, bloodgroup, gender, bupid, role, email, password });
        return res.status(400).json({ message: 'All required fields must be filled.' });
    }

    try {
        const [existingUsers] = await pool.query('SELECT * FROM users WHERE bupid = ? OR email = ?', [bupid, email]);
        console.log('Existing users check result:', existingUsers);

        if (existingUsers.length > 0) {
            if (existingUsers.some(user => user.bupid === bupid)) {
                return res.status(409).json({ message: 'BUP ID already registered.' });
            }
            if (existingUsers.some(user => user.email === email)) {
                return res.status(409).json({ message: 'Email already registered.' });
            }
        }

        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);

        const query = `
            INSERT INTO users (
                name, department, batch, address, religion, bloodgroup, gender,
                bupid, role, facebook, instagram, linkedin, email, phone, password
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `;
        const values = [
            name, department, batch, address, religion, bloodgroup, gender,
            bupid, role, facebook, instagram, linkedin, email, phone, hashedPassword
        ];
        console.log('Executing INSERT query with values (password hashed):', values.slice(0, -1));

        const [result] = await pool.query(query, values);
        console.log(`New user registered: ${name} (${bupid}) with alumni_id: ${result.insertId}`);
        res.status(201).json({
            message: 'User registered successfully!',
            alumni_id: result.insertId
        });

    } catch (error) {
        console.error('Error during signup:', error);
        if (error.code === 'ER_DUP_ENTRY') {
            res.status(409).json({ message: 'Duplicate BUP ID or email detected.' });
        } else if (error.sqlMessage && error.sqlMessage.includes('Incorrect integer value')) {
            res.status(400).json({ message: 'Batch must be a valid number.' });
        } else {
            res.status(500).json({ message: 'An unexpected server error occurred. Please try again later.', error: error.message });
        }
    }
});

// --- User Login Endpoint ---
app.post('/api/login', async (req, res) => {
    const { bupid, password, role } = req.body;

    if (!bupid || !password || !role) {
        return res.status(400).json({ message: 'Please provide BUP ID, password, and role.' });
    }

    try {
        const [rows] = await pool.query(
            `SELECT alumni_id, name, bupid, role, password FROM users WHERE bupid = ? AND role = ?`,
            [bupid, role]
        );

        const user = rows[0];

        if (!user) {
            return res.status(401).json({ message: 'Invalid BUP ID or Role.' });
        }

        const passwordMatch = await bcrypt.compare(password, user.password);

        if (!passwordMatch) {
            return res.status(401).json({ message: 'Invalid password.' });
        }

        console.log(`User logged in: ${user.name} (${user.bupid}) as ${user.role}`);
        console.log('User alumni_id from DB before JWT sign:', user.alumni_id);

        const token = jwt.sign(
            { alumni_id: user.alumni_id, bupid: user.bupid, role: user.role, name: user.name },
            JWT_SECRET,
            { expiresIn: '1h' }
        );

        console.log('Generated JWT:', token);

        res.status(200).json({
            message: 'Login successful!',
            token: token,
            user: { alumni_id: user.alumni_id, name: user.name, role: user.role, bupid: user.bupid }
        });

    } catch (error) {
        console.error('Error during login:', error);
        res.status(500).json({ message: 'Server error during login.', error: error.message });
    }
});

// --- API Endpoint for fetching user's own details (requires authentication) 
app.get('/api/me', authenticateToken, async (req, res) => {
    console.log('/api/me route handler hit after authentication.');
    console.log('Querying for user alumni_id:', req.user.alumni_id);

    try {
        const [rows] = await pool.query(
            'SELECT alumni_id, name, department, batch, email, phone, role, bupid, address, religion, bloodgroup, gender, facebook, instagram, linkedin FROM users WHERE alumni_id = ?',
            [req.user.alumni_id]
        );

        if (rows.length === 0) {
            console.log('User data not found for alumni_id:', req.user.alumni_id);
            return res.status(404).json({ message: 'User data not found.' });
        }

        const userProfile = rows[0];
        // Ensure bup_id is sent as bupid in the response (consistent with DB)
        // If your frontend expects 'bup_id', you might map it here:
        // userProfile.bup_id = userProfile.bupid; // Add this line if frontend expects bup_id
        // delete userProfile.bupid; // Remove original bupid if you've mapped it

        res.json(userProfile);
    } catch (error) {
        console.error('Error fetching user data for /api/me:', error);
        res.status(500).json({ message: 'Error fetching user profile.', error: error.message });
    }
});

// --- API Endpoint for updating user's own details (requires authentication) ---
app.put('/api/me', authenticateToken, async (req, res) => {
    console.log('PUT /api/me route hit for updating user profile.');
    const alumniId = req.user.alumni_id;

    const {
        name,
        department,
        batch,
        address,
        religion,
        bloodgroup,
        gender,
        facebook,
        instagram,
        linkedin,
        email,
        phone
    } = req.body;

    if (!name || !email) {
        console.log('Missing required fields for update: name or email.');
        return res.status(400).json({ message: 'Name and Email are required fields.' });
    }

    let connection;
    try {
        connection = await pool.getConnection();
        await connection.beginTransaction();

        const [emailCheck] = await connection.query(
            'SELECT alumni_id FROM users WHERE email = ? AND alumni_id != ?',
            [email, alumniId]
        );
        if (emailCheck.length > 0) {
            await connection.rollback();
            return res.status(409).json({ message: 'Email already in use by another account.' });
        }

        const queryParts = [];
        const queryValues = [];

        if (name !== undefined) { queryParts.push('name = ?'); queryValues.push(name); }
        if (department !== undefined) { queryParts.push('department = ?'); queryValues.push(department); }
        const parsedBatch = batch ? parseInt(batch) : null;
        if (!isNaN(parsedBatch) || batch === '') { queryParts.push('batch = ?'); queryValues.push(parsedBatch); }
        
        if (address !== undefined) { queryParts.push('address = ?'); queryValues.push(address); }
        if (religion !== undefined) { queryParts.push('religion = ?'); queryValues.push(religion); }
        if (bloodgroup !== undefined) { queryParts.push('bloodgroup = ?'); queryValues.push(bloodgroup); }
        if (gender !== undefined) { queryParts.push('gender = ?'); queryValues.push(gender); }
        if (facebook !== undefined) { queryParts.push('facebook = ?'); queryValues.push(facebook); }
        if (instagram !== undefined) { queryParts.push('instagram = ?'); queryValues.push(instagram); }
        if (linkedin !== undefined) { queryParts.push('linkedin = ?'); queryValues.push(linkedin); }
        if (email !== undefined) { queryParts.push('email = ?'); queryValues.push(email); }
        if (phone !== undefined) { queryParts.push('phone = ?'); queryValues.push(phone); }

        if (queryParts.length === 0) {
            await connection.rollback();
            return res.status(400).json({ message: 'No fields provided for update.' });
        }

        const updateQuery = `UPDATE users SET ${queryParts.join(', ')} WHERE alumni_id = ?`;
        queryValues.push(alumniId);

        console.log('Executing UPDATE query for alumni_id:', alumniId, 'with values:', queryValues);

        const [result] = await connection.query(updateQuery, queryValues);

        if (result.affectedRows === 0) {
            await connection.commit();
            return res.status(200).json({ message: 'Profile updated successfully (or no changes needed).' });
        }

        await connection.commit();
        console.log('User profile updated successfully for alumni_id:', alumniId);
        res.status(200).json({ message: 'Profile updated successfully!' });

    } catch (error) {
        if (connection) {
            try {
                await connection.rollback();
                console.error('Transaction rolled back due to error.');
            } catch (rollbackError) {
                console.error('Error during transaction rollback:', rollbackError);
            }
        }
        console.error('Error updating user profile via PUT /api/me:', error);
        if (error.code === 'ER_TRUNCATED_WRONG_VALUE_FOR_FIELD') {
            return res.status(400).json({ message: 'Invalid data format for one or more fields. Please check your input (e.g., batch must be a number).', error: error.sqlMessage });
        }
        res.status(500).json({ message: 'Failed to update profile due to a server error.', error: error.message });
    } finally {
        if (connection) connection.release();
    }
});

// --- API Endpoint to get all events (accessible by all authenticated users, e.g., students for Browse) ---
app.get('/api/events', authenticateToken, async (req, res) => {
    try {
        const [events] = await pool.query('SELECT * FROM events ORDER BY event_date DESC, event_time DESC');
        res.json(events);
    } catch (error) {
        console.error('Error fetching all events:', error);
        res.status(500).json({ message: 'Error fetching events from database.' });
    }
});

// --- API Endpoint for students/alumni to "register" for an event ---
app.post('/api/events/:eventId/register', authenticateToken, async (req, res) => {
    const eventId = req.params.eventId;
    const userIdFromToken = req.user.alumni_id;

    if (req.user.role !== 'Student' && req.user.role !== 'Alumni') {
        return res.status(403).json({ message: 'Only students and alumni can register for events.' });
    }

    if (!eventId || !userIdFromToken) {
        return res.status(400).json({ message: 'Event ID and User ID are required.' });
    }

    let connection;
    try {
        connection = await pool.getConnection();

        const [eventRows] = await connection.query('SELECT * FROM events WHERE event_id = ?', [eventId]);
        if (eventRows.length === 0) {
            return res.status(404).json({ message: 'Event not found.' });
        }

        const [existingRegistration] = await connection.query(
            'SELECT * FROM event_registrations WHERE event_id = ? AND student_id = ?',
            [eventId, userIdFromToken]
        );

        if (existingRegistration.length > 0) {
            return res.status(409).json({ message: 'You have already registered for this event.' });
        }

        const [result] = await connection.query(
            'INSERT INTO event_registrations (event_id, student_id) VALUES (?, ?)',
            [eventId, userIdFromToken]
        );

        res.status(201).json({ message: 'Registration recorded successfully.', registrationId: result.insertId });

    } catch (error) {
        if (error.code === 'ER_DUP_ENTRY') {
            return res.status(409).json({ message: 'You have already registered for this event.' });
        }
        console.error('Error recording event registration:', error);
        res.status(500).json({ message: 'Error recording event registration.' });
    } finally {
        if (connection) connection.release();
    }
});


// --- API Endpoints for Event Management by Alumni ---

// 1. GET /api/alumni/my-events: Fetch events created by the logged-in alumni
app.get('/api/alumni/my-events', authenticateToken, authorizeAlumni, async (req, res) => {
    const alumniId = req.user.alumni_id;

    try {
        const [events] = await pool.query(
            'SELECT * FROM events WHERE creator_id = ? ORDER BY event_date DESC, event_time DESC',
            [alumniId]
        );
        res.json(events);
    } catch (error) {
        console.error('Error fetching alumni events:', error);
        res.status(500).json({ message: 'Error fetching events.' });
    }
});

// 2. POST /api/events: Create a new event
app.post('/api/events', authenticateToken, authorizeAlumni, async (req, res) => {
    const { title, description, event_date, event_time, location, organizer, registration_link } = req.body;
    const creatorId = req.user.alumni_id;

    if (!title || !event_date || !location) {
        return res.status(400).json({ message: 'Title, date, and location are required.' });
    }

    try {
        const [result] = await pool.query(
            'INSERT INTO events (title, description, event_date, event_time, location, organizer, registration_link, creator_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            [title, description, event_date, event_time, location, organizer, registration_link, creatorId]
        );
        res.status(201).json({ message: 'Event created successfully.', eventId: result.insertId });
    } catch (error) {
        console.error('Error creating event:', error);
        res.status(500).json({ message: 'Error creating event.' });
    }
});

// 3. PUT /api/events/:id: Update an existing event
app.put('/api/events/:id', authenticateToken, authorizeAlumni, async (req, res) => {
    const eventId = req.params.id;
    const { title, description, event_date, event_time, location, organizer, registration_link } = req.body;
    const alumniId = req.user.alumni_id;

    if (!title || !event_date || !location) {
        return res.status(400).json({ message: 'Title, date, and location are required.' });
    }

    try {
        const [eventCheck] = await pool.query('SELECT creator_id FROM events WHERE event_id = ?', [eventId]);
        if (eventCheck.length === 0) {
            return res.status(404).json({ message: 'Event not found.' });
        }
        if (eventCheck[0].creator_id !== alumniId) {
            return res.status(403).json({ message: 'You are not authorized to update this event.' });
        }

        const [result] = await pool.query(
            'UPDATE events SET title = ?, description = ?, event_date = ?, event_time = ?, location = ?, organizer = ?, registration_link = ? WHERE event_id = ?',
            [title, description, event_date, event_time, location, organizer, registration_link, eventId]
        );

        if (result.affectedRows === 0) {
            return res.status(404).json({ message: 'Event not found or no changes made.' });
        }
        res.json({ message: 'Event updated successfully.' });
    } catch (error) {
        console.error('Error updating event:', error);
        res.status(500).json({ message: 'Error updating event.' });
    }
});

// 4. DELETE /api/events/:id: Delete an event
app.delete('/api/events/:id', authenticateToken, authorizeAlumni, async (req, res) => {
    const eventId = req.params.id;
    const alumniId = req.user.alumni_id;

    try {
        const [eventCheck] = await pool.query('SELECT creator_id FROM events WHERE event_id = ?', [eventId]);
        if (eventCheck.length === 0) {
            return res.status(404).json({ message: 'Event not found.' });
        }
        if (eventCheck[0].creator_id !== alumniId) {
            return res.status(403).json({ message: 'You are not authorized to delete this event.' });
        }

        const [result] = await pool.query('DELETE FROM events WHERE event_id = ?', [eventId]);
        if (result.affectedRows === 0) {
            return res.status(404).json({ message: 'Event not found.' });
        }
        res.json({ message: 'Event deleted successfully.' });
    } catch (error) {
        console.error('Error deleting event:', error);
        res.status(500).json({ message: 'Error deleting event.' });
    }
});

// 5. GET /api/events/:eventId/registrations: Fetch registered students for a specific event
app.get('/api/events/:eventId/registrations', authenticateToken, authorizeAlumni, async (req, res) => {
    const eventId = req.params.eventId;
    const alumniId = req.user.alumni_id;

    try {
        const [eventCheck] = await pool.query('SELECT creator_id FROM events WHERE event_id = ?', [eventId]);
        if (eventCheck.length === 0) {
            return res.status(404).json({ message: 'Event not found.' });
        }
        if (eventCheck[0].creator_id !== alumniId) {
            return res.status(403).json({ message: 'You are not authorized to view registrations for this event.' });
        }

        const [registrations] = await pool.query(
            `SELECT er.registration_id, er.registered_at,
                     u.alumni_id AS user_id, u.name AS full_name, u.email, u.phone AS phone_number, u.department, u.batch
             FROM event_registrations er
             JOIN users u ON er.student_id = u.alumni_id
             WHERE er.event_id = ?
             ORDER BY er.registered_at DESC`,
            [eventId]
        );
        res.json(registrations);

    } catch (error) {
        console.error('Error fetching event registrations:', error);
        res.status(500).json({ message: 'Error fetching event registrations.' });
    }
});

// `POST /api/mentorship/offers` - Create a new mentorship offer
app.post('/api/mentorship/offers', authenticateToken, authorizeAlumni, async (req, res) => {
    const { title, description, expertise_areas, availability, contact_preference } = req.body;
    const alumni_id = req.user.alumni_id;

    if (!title || !description || !expertise_areas || !availability || !contact_preference) {
        return res.status(400).json({ message: 'All fields (title, description, expertise_areas, availability, contact_preference) are required.' });
    }

    try {
        const query = `
            INSERT INTO mentorship_offers (alumni_id, title, description, expertise_areas, availability, contact_preference, status)
            VALUES (?, ?, ?, ?, ?, ?, 'active')
        `;
        const [result] = await pool.query(query, [alumni_id, title, description, expertise_areas, availability, contact_preference]);

        res.status(201).json({
            message: 'Mentorship offer created successfully!',
            offer_id: result.insertId
        });

    } catch (error) {
        console.error('Error creating mentorship offer:', error);
        res.status(500).json({ message: 'Failed to create mentorship offer. Please try again later.' });
    }
});

//Fetch all mentorship offers created by the logged-in alumnus
app.get('/api/mentorship/offers/me', authenticateToken, authorizeAlumni, async (req, res) => {
    const alumni_id = req.user.alumni_id;

    try {
        const query = `
            SELECT
                offer_id, title, description, expertise_areas, availability, contact_preference, status, created_at, updated_at
            FROM mentorship_offers
            WHERE alumni_id = ?
            ORDER BY created_at DESC;
        `;
        const [offers] = await pool.query(query, [alumni_id]);
        res.status(200).json(offers);
    } catch (error) {
        console.error('Error fetching mentor\'s own offers:', error);
        res.status(500).json({ message: 'Failed to fetch your mentorship offers.' });
    }
});

// Update an alumnus's mentorship offer
app.put('/api/mentorship/offers/:offer_id', authenticateToken, authorizeAlumni, async (req, res) => {
    const { offer_id } = req.params;
    const alumni_id = req.user.alumni_id;
    const { title, description, expertise_areas, availability, contact_preference, status } = req.body;

    const updateFields = [];
    const updateValues = [];

    if (title !== undefined) { updateFields.push('title = ?'); updateValues.push(title); }
    if (description !== undefined) { updateFields.push('description = ?'); updateValues.push(description); }
    if (expertise_areas !== undefined) { updateFields.push('expertise_areas = ?'); updateValues.push(expertise_areas); }
    if (availability !== undefined) { updateFields.push('availability = ?'); updateValues.push(availability); }
    if (contact_preference !== undefined) { updateFields.push('contact_preference = ?'); updateValues.push(contact_preference); }
    if (status !== undefined) { updateFields.push('status = ?'); updateValues.push(status); }

    if (updateFields.length === 0) {
        return res.status(400).json({ message: 'No fields provided for update.' });
    }

    let connection;
    try {
        connection = await pool.getConnection();
        await connection.beginTransaction();

        const [offerCheck] = await connection.query(
            'SELECT alumni_id FROM mentorship_offers WHERE offer_id = ?',
            [offer_id]
        );

        if (offerCheck.length === 0) {
            await connection.rollback();
            return res.status(404).json({ message: 'Mentorship offer not found.' });
        }
        if (offerCheck[0].alumni_id !== alumni_id) {
            await connection.rollback();
            return res.status(403).json({ message: 'You are not authorized to update this offer.' });
        }

        updateValues.push(offer_id);
        const query = `UPDATE mentorship_offers SET ${updateFields.join(', ')}, updated_at = CURRENT_TIMESTAMP WHERE offer_id = ?`;

        const [result] = await connection.query(query, updateValues);

        if (result.affectedRows === 0) {
            await connection.commit();
            return res.status(200).json({ message: 'Mentorship offer found, but no changes were applied (data was identical).' });
        }

        await connection.commit();
        res.status(200).json({ message: 'Mentorship offer updated successfully!' });

    } catch (error) {
        if (connection) await connection.rollback();
        console.error('Error updating mentorship offer:', error);
        res.status(500).json({ message: 'Failed to update mentorship offer. Please try again later.' });
    } finally {
        if (connection) connection.release();
    }
});

// NEW: Delete an alumnus's mentorship offer
app.delete('/api/mentorship/offers/:offer_id', authenticateToken, authorizeAlumni, async (req, res) => {
    const { offer_id } = req.params;
    const alumni_id = req.user.alumni_id;

    let connection;
    try {
        connection = await pool.getConnection();
        await connection.beginTransaction();

        const [offerCheck] = await connection.query(
            'SELECT alumni_id FROM mentorship_offers WHERE offer_id = ?',
            [offer_id]
        );

        if (offerCheck.length === 0) {
            await connection.rollback();
            return res.status(404).json({ message: 'Mentorship offer not found.' });
        }
        if (offerCheck[0].alumni_id !== alumni_id) {
            await connection.rollback();
            return res.status(403).json({ message: 'You are not authorized to delete this offer.' });
        }

        const [result] = await connection.query(
            'DELETE FROM mentorship_offers WHERE offer_id = ? AND alumni_id = ?',
            [offer_id, alumni_id]
        );

        if (result.affectedRows === 0) {
            await connection.rollback();
            return res.status(404).json({ message: 'Mentorship offer not found or already deleted.' });
        }

        await connection.commit();
        res.status(200).json({ message: 'Mentorship offer deleted successfully!' });

    } catch (error) {
        if (connection) await connection.rollback();
        console.error('Error deleting mentorship offer:', error);
        res.status(500).json({ message: 'Failed to delete mentorship offer. Please try again later.' });
    } finally {
        if (connection) connection.release();
    }
});


//Fetch all applications for a mentor's offers
app.get('/api/mentorship/applications/my-offers', authenticateToken, authorizeAlumni, async (req, res) => {
    const alumni_id = req.user.alumni_id;

    try {
        const query = `
            SELECT
                ma.application_id,
                ma.offer_id,
                mo.title AS offer_title,
                ma.student_id,
                u.name AS student_name,
                u.department AS student_department,
                u.email AS student_email,
                u.phone AS student_phone,
                ma.message,
                ma.status AS application_status,
                ma.applied_at
            FROM mentorship_applications ma
            JOIN mentorship_offers mo ON ma.offer_id = mo.offer_id
            JOIN users u ON ma.student_id = u.alumni_id
            WHERE mo.alumni_id = ?
            ORDER BY ma.applied_at DESC;
        `;
        const [applications] = await pool.query(query, [alumni_id]);
        res.status(200).json(applications);
    } catch (error) {
        console.error('Error fetching applications for mentor\'s offers:', error);
        res.status(500).json({ message: 'Failed to fetch applications for your mentorship offers.' });
    }
});

//Approve or reject a student's application
app.put('/api/mentorship/applications/:application_id/status', authenticateToken, authorizeAlumni, async (req, res) => {
    const { application_id } = req.params;
    const { status } = req.body;

    if (!['approved', 'rejected'].includes(status)) {
        return res.status(400).json({ message: 'Invalid status provided. Must be "approved" or "rejected".' });
    }

    let connection;
    try {
        connection = await pool.getConnection();
        await connection.beginTransaction();

        const [applicationCheck] = await connection.query(
            `SELECT ma.application_id, ma.student_id, ma.offer_id, ma.status AS current_status, mo.alumni_id AS offer_alumni_id
             FROM mentorship_applications ma
             JOIN mentorship_offers mo ON ma.offer_id = mo.offer_id
             WHERE ma.application_id = ?`,
            [application_id]
        );

        if (applicationCheck.length === 0) {
            await connection.rollback();
            return res.status(404).json({ message: 'Mentorship application not found.' });
        }

        const application = applicationCheck[0];

        if (application.offer_alumni_id !== alumni_id) {
            await connection.rollback();
            return res.status(403).json({ message: 'You are not authorized to update this application.' });
        }

        if (application.current_status !== 'pending') {
            await connection.rollback();
            return res.status(400).json({ message: `Application is already ${application.current_status}. Cannot change.` });
        }

        const [result] = await connection.query(
            'UPDATE mentorship_applications SET status = ? WHERE application_id = ?',
            [status, application_id]
        );

        if (result.affectedRows === 0) {
            await connection.rollback();
            return res.status(500).json({ message: 'Failed to update application status.' });
        }

        await connection.commit();
        res.status(200).json({ message: `Application ${status} successfully.` });

    } catch (error) {
        if (connection) await connection.rollback();
        console.error('Error updating application status:', error);
        res.status(500).json({ message: 'Failed to update application status. Please try again later.' });
    } finally {
        if (connection) connection.release();
    }
});

// Create a new session (after approval)
app.post('/api/mentorship/sessions/schedule', authenticateToken, authorizeAlumni, async (req, res) => {
    const { application_id, session_date, session_time, meeting_link } = req.body;
    const mentor_id = req.user.alumni_id;

    if (!application_id || !session_date || !session_time || !meeting_link) {
        return res.status(400).json({ message: 'Application ID, session date, time, and meeting link are required.' });
    }

    let connection;
    try {
        connection = await pool.getConnection();
        await connection.beginTransaction();

        const [applicationCheck] = await connection.query(
            `SELECT ma.application_id, ma.student_id, ma.offer_id, ma.status AS application_status, mo.alumni_id AS offer_alumni_id
             FROM mentorship_applications ma
             JOIN mentorship_offers mo ON ma.offer_id = mo.offer_id
             WHERE ma.application_id = ?`,
            [application_id]
        );

        if (applicationCheck.length === 0) {
            await connection.rollback();
            return res.status(404).json({ message: 'Application not found.' });
        }

        const application = applicationCheck[0];

        if (application.offer_alumni_id !== mentor_id) {
            await connection.rollback();
            return res.status(403).json({ message: 'You are not authorized to create a session for this application.' });
        }

        if (application.application_status !== 'approved') {
            await connection.rollback();
            return res.status(400).json({ message: 'Only approved applications can have sessions scheduled.' });
        }

        const [existingSession] = await connection.query(
            'SELECT session_id FROM mentorship_sessions WHERE application_id = ?',
            [application_id]
        );
        if (existingSession.length > 0) {
            await connection.rollback();
            return res.status(409).json({ message: 'A session for this application has already been scheduled.' });
        }

        const query = `
            INSERT INTO mentorship_sessions (application_id, offer_id, mentor_id, student_id, session_date, session_time, meeting_link)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        `;
        const [result] = await connection.query(query, [
            application_id,
            application.offer_id,
            mentor_id,
            application.student_id,
            session_date,
            session_time,
            meeting_link
        ]);

        await connection.query(
            'UPDATE mentorship_applications SET status = ? WHERE application_id = ?',
            ['session_scheduled', application_id]
        );

        await connection.commit();
        res.status(201).json({ message: 'Mentorship session scheduled successfully!', session_id: result.insertId });

    } catch (error) {
        if (connection) await connection.rollback();
        console.error('Error scheduling mentorship session:', error);
        res.status(500).json({ message: 'Failed to schedule mentorship session. Please try again later.' });
    } finally {
        if (connection) connection.release();
    }
});

//Fetch all sessions where the logged-in alumnus is the mentor
app.get('/api/mentorship/sessions/my-mentorships', authenticateToken, authorizeAlumni, async (req, res) => {
    const mentor_id = req.user.alumni_id;

    try {
        const query = `
            SELECT
                ms.session_id,
                ms.application_id,
                ms.session_date,
                ms.session_time,
                ms.meeting_link,
                ms.status AS session_status,
                mo.title AS offer_title,
                u.name AS student_name,
                u.email AS student_email,
                u.phone AS student_phone,
                u.department AS student_department
            FROM mentorship_sessions ms
            JOIN mentorship_applications ma ON ms.application_id = ma.application_id
            JOIN mentorship_offers mo ON ma.offer_id = mo.offer_id
            JOIN users u ON ms.student_id = u.alumni_id
            WHERE ms.mentor_id = ?
            ORDER BY ms.session_date DESC, ms.session_time DESC;
        `;
        const [sessions] = await pool.query(query, [mentor_id]);
        res.status(200).json(sessions);
    } catch (error) {
        console.error('Error fetching mentor\'s sessions:', error);
        res.status(500).json({ message: 'Failed to fetch your mentorship sessions.' });
    }
});

app.get('/api/mentorship/applications/my-applications', authenticateToken, async (req, res) => {
    if (req.user.role !== 'Student') {
        return res.status(403).json({ message: 'Access Denied: Only students can view their applications.' });
    }

    const student_id = req.user.alumni_id;

    try {
        const query = `
            SELECT
                ma.application_id,
                ma.offer_id,
                ma.message,
                ma.status AS application_status,
                ma.applied_at,
                mo.title AS offer_title,
                u.name AS mentor_name,
                u.department AS mentor_department
            FROM mentorship_applications ma
            JOIN mentorship_offers mo ON ma.offer_id = mo.offer_id
            JOIN users u ON mo.alumni_id = u.alumni_id
            WHERE ma.student_id = ?
            ORDER BY ma.applied_at DESC;
        `;
        const [applications] = await pool.query(query, [student_id]);
        res.status(200).json(applications);
    } catch (error) {
        console.error('Error fetching student\'s applications:', error);
        res.status(500).json({ message: 'Failed to fetch your mentorship applications.' });
    }
});

//Fetch all active mentorship offers for students to browse
app.get('/api/mentorship/offers', authenticateToken, async (req, res) => {
    try {
        const query = `
            SELECT
                mo.offer_id,
                mo.title,
                mo.description,
                mo.expertise_areas,
                mo.availability,
                mo.contact_preference,
                u.alumni_id AS mentor_id,
                u.name AS mentor_name,
                u.department AS mentor_department,
                u.email AS mentor_email,
                u.linkedin AS mentor_linkedin,
                u.phone AS mentor_phone
            FROM mentorship_offers mo
            JOIN users u ON mo.alumni_id = u.alumni_id
            WHERE mo.status = 'active'
            ORDER BY mo.created_at DESC;
        `;
        const [offers] = await pool.query(query);

        res.status(200).json(offers);

    } catch (error) {
        console.error('Error fetching all active mentorship offers:', error);
        res.status(500).json({ message: 'Failed to fetch mentorship offers. Please try again later.' });
    }
});

// Submit an application to a mentorship offer
app.post('/api/mentorship/applications', authenticateToken, async (req, res) => {
    if (req.user.role !== 'Student') {
        return res.status(403).json({ message: 'Access Denied: Only students can apply for mentorships.' });
    }

    const { offer_id, message } = req.body;
    const student_id = req.user.alumni_id;

    if (!offer_id || !message) {
        return res.status(400).json({ message: 'Offer ID and application message are required.' });
    }

    let connection;
    try {
        connection = await pool.getConnection();
        await connection.beginTransaction();

        const [offerCheck] = await connection.query(
            'SELECT offer_id, status FROM mentorship_offers WHERE offer_id = ?',
            [offer_id]
        );
        if (offerCheck.length === 0 || offerCheck[0].status !== 'active') {
            await connection.rollback();
            return res.status(404).json({ message: 'Mentorship offer not found or is not active.' });
        }

        const [existingApplication] = await connection.query(
            'SELECT application_id FROM mentorship_applications WHERE offer_id = ? AND student_id = ?',
            [offer_id, student_id]
        );
        if (existingApplication.length > 0) {
            await connection.rollback();
            return res.status(409).json({ message: 'You have already applied for this mentorship offer.' });
        }

        const query = `
            INSERT INTO mentorship_applications (offer_id, student_id, message, status)
            VALUES (?, ?, ?, 'pending')
        `;
        const [result] = await connection.query(query, [offer_id, student_id, message]);

        await connection.commit();
        res.status(201).json({ message: 'Mentorship application submitted successfully!', application_id: result.insertId });

    } catch (error) {
        if (connection) await connection.rollback();
        console.error('Error submitting mentorship application:', error);
        res.status(500).json({ message: 'Failed to submit mentorship application. Please try again later.' });
    } finally {
        if (connection) connection.release();
    }
});

//Fetch all sessions where the logged-in student is the mentee
app.get('/api/mentorship/sessions/my-sessions', authenticateToken, async (req, res) => {
    if (req.user.role !== 'Student') {
        return res.status(403).json({ message: 'Access Denied: Only students can view their mentee sessions.' });
    }

    const student_id = req.user.alumni_id;

    try {
        const query = `
            SELECT
                ms.session_id,
                ms.application_id,
                ms.session_date,
                ms.session_time,
                ms.meeting_link,
                ms.status AS session_status,
                mo.title AS offer_title,
                u.name AS mentor_name,
                u.email AS mentor_email,
                u.phone AS mentor_phone,
                u.department AS mentor_department,
                mo.expertise_areas AS mentor_expertise_areas
            FROM mentorship_sessions ms
            JOIN mentorship_applications ma ON ms.application_id = ma.application_id
            JOIN mentorship_offers mo ON ma.offer_id = mo.offer_id
            JOIN users u ON ms.mentor_id = u.alumni_id
            WHERE ms.student_id = ?
            ORDER BY ms.session_date DESC, ms.session_time DESC;
        `;
        const [sessions] = await pool.query(query, [student_id]);
        res.status(200).json(sessions);
    } catch (error) {
        console.error('Error fetching student\'s sessions:', error);
        res.status(500).json({ message: 'Failed to fetch your mentorship sessions.' });
    }
});

// --- NEW ALUMNI DIRECTORY ENDPOINT ---
app.get('/api/alumni-directory', authenticateToken, authorizeAlumni, async (req, res) => {
    console.log('--- /api/alumni-directory route hit ---');
    try {
        const { name, department, batch, location } = req.query;
        console.log('Received filters:', { name, department, batch, location });

        let query = `
            SELECT
                name,
                email,
                department,
                batch,
                address AS location,
                bloodgroup AS bloodGroup,
                bupid AS alumniID,
                facebook AS facebook_link,
                instagram AS instagram_link,
                linkedin AS linkedin_link,
                phone,
                profile_pic_url
            FROM users
            WHERE role = ?
        `;
        const params = ['Alumni'];

        if (name) {
            query += ' AND name LIKE ?';
            params.push(`%${name}%`);
        }
        if (department) {
            query += ' AND department = ?';
            params.push(department);
        }
        if (batch) {
            query += ' AND batch = ?';
            params.push(parseInt(batch));
        }
        if (location) {
            query += ' AND address LIKE ?';
            params.push(`%${location}%`);
        }

        query += ' ORDER BY name ASC';

        console.log('Executing query:', query);
        console.log('Query parameters:', params);

        const [alumni] = await pool.query(query, params);
        console.log('Query executed successfully. Number of alumni found:', alumni.length);

        const formattedAlumni = alumni.map(a => ({
            name: a.name,
            department: a.department,
            batch: a.batch,
            location: a.location,
            bloodGroup: a.bloodGroup,
            alumniID: a.alumniID,
            email: a.email,
            photo: a.profile_pic_url || 'Resources/default-profile.jpg',
            socials: {
                facebook: a.facebook_link,
                instagram: a.instagram_link,
                linkedin: a.linkedin_link
            },
            phone: a.phone
        }));
        console.log('Data formatted successfully. Sending response.');

        res.json(formattedAlumni);

    } catch (error) {
        console.error('*** ERROR IN /api/alumni-directory ROUTE ***');
        console.error('Error details:', error);
        res.status(500).json({ message: 'Error fetching alumni directory from database.' });
    }
});
// NEW ENDPOINT: Alumni Directory for Students (Facebook & Instagram removed)
app.get('/api/student-alumni-directory', authenticateToken, async (req, res) => {
    console.log('--- /api/student-alumni-directory route hit ---'); 
    const { name, department, batch, location } = req.query; // 

    let query = `
        SELECT
            u.alumni_id AS alumniID,
            u.name,
            u.email,
            u.department,
            u.batch,
            u.bloodgroup AS bloodGroup,       -- Corrected: uses 'bloodgroup' from Users table
            u.address AS location,            -- Corrected: uses 'address' from Users table as 'location'
            u.profile_pic_url AS photo,       -- Corrected: uses 'profile_pic_url' from Users table
            JSON_OBJECT(
                'facebook', u.facebook,       -- Corrected: uses 'facebook' from Users table
                'instagram', u.instagram,     -- Corrected: uses 'instagram' from Users table
                'linkedin', u.linkedin        -- Corrected: uses 'linkedin' from Users table
            ) AS socials
        FROM
            Users u
        WHERE
            u.role = 'alumni'
    `;
    const queryParams = [];

    if (name) {
        query += ` AND u.name LIKE ?`;
        queryParams.push(`%${name}%`);
    }
    if (department) {
        query += ` AND u.department = ?`;
        queryParams.push(department);
    }
    if (batch) {
        query += ` AND u.batch = ?`;
        queryParams.push(batch);
    }
    if (location) { 
        query += ` AND u.address LIKE ?`; 
        queryParams.push(`%${location}%`);
    }

    try {
        console.log('Executing query for student directory:', query); // For debugging
        console.log('Query parameters for student directory:', queryParams); // For debugging
        const [rows] = await pool.query(query, queryParams);

        const alumniListForStudents = rows.map(alumni => {
            // Note: JSON_OBJECT directly creates JSON, so parsing might not be necessary
            // if it's returning as an object. If it's a string, keep JSON.parse.
            // Let's assume for now it needs parsing based on your previous code.
            if (typeof alumni.socials === 'string') {
                try {
                    alumni.socials = JSON.parse(alumni.socials);
                } catch (e) {
                    console.error("Failed to parse socials JSON for alumni (student view):", alumni.name, e);
                    alumni.socials = {};
                }
            } else if (!alumni.socials) {
                alumni.socials = {}; // Ensure it's an object even if null/undefined
            }

    
            delete alumni.socials.facebook;
            delete alumni.socials.instagram;
            

            return alumni;
        });

        console.log(`Query executed successfully for student directory. Number of alumni found: ${alumniListForStudents.length}`); // For debugging
        console.log('Data formatted for students. Sending response.'); // For debugging
        res.json(alumniListForStudents);

    } catch (err) {
        console.error('Error fetching alumni for student directory:', err);
        res.status(500).json({ message: 'Internal server error while fetching student alumni directory.' });
    }
});
// NEW ENDPOINT: Student Directory (Accessible by any authenticated user, primarily for students)
app.get('/api/student-directory', authenticateToken, async (req, res) => {
    console.log('--- /api/student-directory route hit ---'); // For debugging

    const { name, department, batch, location } = req.query; // 'location' maps to 'address' in Users table

    let query = `
        SELECT
            u.alumni_id AS userID,             -- Using alumni_id as a generic user ID
            u.name,
            u.email,
            u.department,
            u.batch,
            u.bloodgroup AS bloodGroup,
            u.address AS location,
            u.profile_pic_url AS photo,
            u.bupid AS studentID,              -- Aliasing bupid as studentID for clarity
            u.linkedin AS linkedin             -- CORRECTED: LinkedIn is now selected
        FROM
            Users u
        WHERE
            u.role = 'Student'
    `;
    const queryParams = [];

    if (name) {
        query += ` AND u.name LIKE ?`;
        queryParams.push(`%${name}%`);
    }
    if (department) {
        query += ` AND u.department = ?`;
        queryParams.push(department);
    }
    if (batch) {
        query += ` AND u.batch = ?`;
        queryParams.push(parseInt(batch));
    }
    if (location) {
        query += ` AND u.address LIKE ?`;
        queryParams.push(`%${location}%`);
    }

    query += ' ORDER BY u.name ASC'; // Order results by student name

    try {
        console.log('Executing query for student directory:', query); // For debugging
        console.log('Query parameters for student directory:', queryParams); // For debugging
        const [rows] = await pool.query(query, queryParams);

        const studentList = rows.map(student => ({
            userID: student.userID,
            name: student.name,
            email: student.email,
            department: student.department,
            batch: student.batch,
            location: student.location,
            bloodGroup: student.bloodGroup,
            photo: student.photo || 'Resources/default-profile.jpg', // Default photo fallback
            studentID: student.studentID,
            linkedin: student.linkedin // CORRECTED: Include the linkedin field here
        }));

        console.log(`Query executed successfully for student directory. Number of students found: ${studentList.length}`); // For debugging
        console.log('Data formatted for students. Sending response.'); // For debugging
        res.json(studentList);

    } catch (err) {
        console.error('Error fetching students for directory:', err);
        res.status(500).json({ message: 'Internal server error while fetching student directory.' });
    }
});
// NEW ENDPOINT: Blood Bank Donors (Accessible by any authenticated user)
app.get('/api/blood-donors', authenticateToken, async (req, res) => {
    console.log('--- /api/blood-donors route hit (after auth) ---'); // For debugging

    const { bloodGroup, department, location } = req.query; // 'location' maps to 'address' in Users table

    let query = `
        SELECT
            u.alumni_id AS userID,
            u.name,
            u.email,
            u.phone AS phone, -- Assuming phone_number is the column for phone
            u.department,
            u.batch,
            u.bloodgroup AS bloodGroup,
            u.address AS location,
            u.profile_pic_url AS photo,
            u.facebook,
            u.linkedin,
            u.instagram
        FROM
            Users u
        WHERE
            u.bloodgroup IS NOT NULL AND u.bloodgroup != '' -- Only include users who have specified a blood group
    `;
    const queryParams = [];

    if (bloodGroup) {
        query += ` AND u.bloodgroup = ?`;
        queryParams.push(bloodGroup);
    }
    if (department) {
        query += ` AND u.department = ?`;
        queryParams.push(department);
    }
    if (location) {
        query += ` AND u.address LIKE ?`;
        queryParams.push(`%${location}%`);
    }

    query += ' ORDER BY u.name ASC'; // Order results by name

    try {
        console.log('Executing query for blood donors:', query); // For debugging
        console.log('Query parameters for blood donors:', queryParams); // For debugging
        const [rows] = await pool.query(query, queryParams);

        // Format data for the frontend (DataTables expects an array of objects)
        const donorList = rows.map(donor => {
            return {
                userID: donor.userID,
                name: donor.name,
                email: donor.email,
                phone: donor.phone,
                department: donor.department,
                batch: donor.batch,
                bloodGroup: donor.bloodGroup,
                location: donor.location,
                photo: donor.photo || 'Resources/default-profile.jpg', // Default photo fallback
                facebook: donor.facebook,
                linkedin: donor.linkedin,
                instagram: donor.instagram
            };
        });

        console.log(`Query executed successfully for blood donors. Number of donors found: ${donorList.length}`); // For debugging
        console.log('Data formatted for blood donors. Sending response.'); // For debugging
        res.json(donorList);

    } catch (err) {
        console.error('Error fetching blood donors:', err);
        res.status(500).json({ message: 'Internal server error while fetching blood donor data.' });
    }
});
// --- Statistics Summary Endpoint (Accessible by ALL) ---
app.get('/api/statistics/summary', async (req, res) => {
    try {
        const [totalUsersRows] = await pool.query('SELECT COUNT(*) AS count FROM users');
        const totalUsers = totalUsersRows[0].count;

        const [alumniCountRows] = await pool.query('SELECT COUNT(*) AS count FROM users WHERE role = "Alumni"');
        const alumniCount = alumniCountRows[0].count;

        const [studentCountRows] = await pool.query('SELECT COUNT(*) AS count FROM users WHERE role = "Student"');
        const studentCount = studentCountRows[0].count;

        const [totalEventsRows] = await pool.query('SELECT COUNT(*) AS count FROM events');
        const totalEvents = totalEventsRows[0].count;

        const [totalMentorshipOffersRows] = await pool.query('SELECT COUNT(*) AS count FROM mentorship_offers');
        const totalMentorshipOffers = totalMentorshipOffersRows[0].count;

        const [totalMentorshipApplicationsRows] = await pool.query('SELECT COUNT(*) AS count FROM mentorship_applications');
        const totalMentorshipApplications = totalMentorshipApplicationsRows[0].count;

        res.status(200).json({
            totalUsers,
            alumniCount,
            studentCount,
            totalEvents,
            totalMentorshipOffers,
            totalMentorshipApplications
        });

    } catch (error) {
        console.error('Error fetching statistics summary:', error);
        res.status(500).json({ message: 'Failed to fetch statistics summary.', error: error.message });
    }
});

// --- Alumni Count by Department Endpoint (Accessible by ALL) ---
app.get('/api/statistics/alumni-by-department', async (req, res) => {
    try {
        const [departmentCounts] = await pool.query(
            'SELECT department, COUNT(*) AS count FROM users WHERE role = "Alumni" GROUP BY department ORDER BY count DESC'
        );
        res.status(200).json(departmentCounts);
    } catch (error) {
        console.error('Error fetching alumni by department:', error);
        res.status(500).json({ message: 'Failed to fetch alumni by department statistics.', error: error.message });
    }
});

// --- Student Count by Department Endpoint (Accessible by ALL) ---
app.get('/api/statistics/students-by-department', async (req, res) => {
    try {
        const [departmentCounts] = await pool.query(
            'SELECT department, COUNT(*) AS count FROM users WHERE role = "Student" GROUP BY department ORDER BY count DESC'
        );
        res.status(200).json(departmentCounts);
    } catch (error) {
        console.error('Error fetching students by department:', error);
        res.status(500).json({ message: 'Failed to fetch students by department statistics.', error: error.message });
    }
});

// --- Mentorship Application Status Counts (Accessible by ALL) ---
app.get('/api/statistics/mentorship-application-status', async (req, res) => {
    try {
        const [statusCounts] = await pool.query(
            'SELECT status, COUNT(*) AS count FROM mentorship_applications GROUP BY status'
        );
        res.status(200).json(statusCounts);
    } catch (error) {
        console.error('Error fetching mentorship application status counts:', error);
        res.status(500).json({ message: 'Failed to fetch mentorship application status statistics.', error: error.message });
    }
});

// --- NEW: Alumni Count by Batch Endpoint (Accessible by ALL) ---
app.get('/api/statistics/alumni-by-batch', async (req, res) => {
    try {
        const [batchCounts] = await pool.query(
            'SELECT batch, COUNT(*) AS count FROM users WHERE role = "Alumni" GROUP BY batch ORDER BY batch ASC'
        );
        res.status(200).json(batchCounts);
    } catch (error) {
        console.error('Error fetching alumni by batch:', error);
        res.status(500).json({ message: 'Failed to fetch alumni by batch statistics.', error: error.message });
    }
});

// --- NEW: Blood Bank Donors by Blood Group Endpoint (Accessible by ALL) ---
app.get('/api/statistics/blood-donors-by-group', async (req, res) => {
    try {
        const [bloodGroupCounts] = await pool.query(
            'SELECT bloodgroup, COUNT(*) AS count FROM users WHERE bloodgroup IS NOT NULL AND bloodgroup != "" GROUP BY bloodgroup ORDER BY count DESC'
        );
        res.status(200).json(bloodGroupCounts);
    } catch (error) {
        console.error('Error fetching blood donors by blood group:', error);
        res.status(500).json({ message: 'Failed to fetch blood donor statistics.', error: error.message });
    }
});

// --- NEW: Mentorship Usage Summary Endpoint (Accessible by ALL) ---
app.get('/api/statistics/mentorship-summary', async (req, res) => {
    try {
        const [totalOffersRows] = await pool.query('SELECT COUNT(*) AS count FROM mentorship_offers');
        const totalMentorships = totalOffersRows[0].count;

        const [activeMentorsRows] = await pool.query('SELECT COUNT(DISTINCT alumni_id) AS count FROM mentorship_offers WHERE status = "active"');
        const activeMentors = activeMentorsRows[0].count;

        const [totalSessionsRows] = await pool.query('SELECT COUNT(*) AS count FROM mentorship_sessions');
        const totalSessions = totalSessionsRows[0].count;

        const [uniqueMentorsInSessionsRows] = await pool.query('SELECT COUNT(DISTINCT mentor_id) AS count FROM mentorship_sessions');
        const uniqueMentorsInSessions = uniqueMentorsInSessionsRows[0].count;

        let avgSessions = 0;
        if (uniqueMentorsInSessions > 0) {
            avgSessions = (totalSessions / uniqueMentorsInSessions).toFixed(1);
        }

        res.status(200).json({
            totalMentorships,
            activeMentors,
            avgSessions: parseFloat(avgSessions)
        });

    } catch (error) {
        console.error('Error fetching mentorship summary:', error);
        res.status(500).json({ message: 'Failed to fetch mentorship summary statistics.', error: error.message });
    }
});

// --- Static File Serving and Root Route (Move these down) ---
// Serve static files (your HTML, CSS, JS, images) from the directory where server.js is located
app.use(express.static(path.join(__dirname)));

// Serve the main index.html file for the root URL
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

// General Error Handling Middleware (Keep this at the very end of your file, before app.listen)
app.use((err, req, res, next) => {
    console.error(err.stack);
    res.status(500).send('Something broke on the server!');
});


// Start the server
app.listen(port, () => {
    console.log(`Server running on http://localhost:${port}`);
    console.log(`Frontend HTML files accessible via http://localhost:${port}`);
    console.log(`Make sure your frontend is served from http://127.0.0.1:5500 for CORS to work correctly.`);
});