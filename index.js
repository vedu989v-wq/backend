const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const mongoose = require('mongoose');

const User = require('./Users');

const app = express();
const JWT_SECRET = process.env.JWT_SECRET || 'YOUR_SUPER_SECRET_KEY';

app.use(express.json());
app.use(cookieParser());

// 🛠️ FIX 1: Expanded CORS origins for production
const frontendOrigins = [
  'http://localhost:3000',
  'http://localhost:3001',
  'https://sdfcfrontend.vercel.app',  // Production frontend
  process.env.FRONTEND_URL,
].filter(Boolean);

app.use(cors({
  origin: frontendOrigins,
  credentials: true,
}));

process.on('unhandledRejection', (reason, promise) => {
  console.error('Unhandled Rejection at:', promise, 'reason:', reason);
});

process.on('uncaughtException', (err) => {
  console.error('Uncaught Exception:', err);
});

// 🛠️ FIX 2: Dynamic MongoDB Connection
// Use a production MongoDB URI from env, and fall back to local only in development.
const isProduction = process.env.NODE_ENV === 'production';
const MONGO_URI = isProduction
  ? process.env.MONGO_URI
  : process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/linkedin_auth_db';
let dbConnected = false;

if (isProduction && !process.env.MONGO_URI) {
  console.error('❌ MONGO_URI is required in production. Set the environment variable in Vercel.');
}

if (!MONGO_URI) {
  console.error('❌ No MongoDB URI provided. Set MONGO_URI in environment variables.');
} else {
  console.log("NODE_ENV =", process.env.NODE_ENV);
  console.log("MONGO_URI exists =", !!process.env.MONGO_URI);
  console.log("Attempting MongoDB connection...");
  mongoose.connect(MONGO_URI, {
    useNewUrlParser: true,
    useUnifiedTopology: true,
  })
    .then(() => {
      dbConnected = true;
      console.log('🚀 Successfully connected to MongoDB!');
    })
    .catch((err) => {
      console.error('❌ MongoDB connection error:', err);
      if (isProduction) {
        console.error('❌ Production DB connect failed. Vercel deployment will still start, but auth routes will return 503 until the DB is available.');
      }
    });
}

const requireDb = async (req, res, next) => {
  try {
    console.log("readyState =", mongoose.connection.readyState);

    if (mongoose.connection.readyState !== 1) {
      console.log("Connecting to Mongo...");

      await mongoose.connect(MONGO_URI);

      console.log("Mongo Connected");
    }

    next();
  } catch (err) {
    console.error("Mongo Error:", err);

    return res.status(503).json({
      success: false,
      message: "Database not available",
      error: err.message
    });
  }
};


// ----------------- ROUTES -----------------

// Base route for a sanity check on Vercel
app.get('/', (req, res) => {
  res.status(200).json({ success: true, message: "Backend is running flawlessly on Vercel!" });
});
// app.get('/debug', (req, res) => {
//   res.json({
//     readyState: mongoose.connection.readyState,
//     mongoUriExists: !!process.env.MONGO_URI,
//     nodeEnv: process.env.NODE_ENV
//   });
// });
app.get('/debug', async (req, res) => {
  try {
    await mongoose.connect(MONGO_URI);

    res.json({
      connected: true,
      readyState: mongoose.connection.readyState
    });
  } catch (err) {
    res.json({
      connected: false,
      error: err.message
    });
  }
});

// 1. REGISTER ROUTE
app.post('/api/auth/register', requireDb, async (req, res) => {
  try {
    const { name, email, password } = req.body;

    const userExists = await User.findOne({ email });
    if (userExists) {
      return res.status(400).json({ success: false, message: 'User already exists' });
    }

    const user = await User.create({ name, email, password });

    res.status(201).json({ success: true, message: 'User registered successfully!' });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// 2. LOGIN ROUTE
app.post('/api/auth/login', requireDb, async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email }).select('+password');
    if (!user) {
      return res.status(401).json({ success: false, message: 'Invalid email or password' });
    }

    const isMatch = await user.matchPassword(password);
    if (!isMatch) {
      return res.status(401).json({ success: false, message: 'Invalid email or password' });
    }

    const token = jwt.sign({ id: user._id }, JWT_SECRET, { expiresIn: '1d' });

    res.cookie('token', token, {
      httpOnly: true,
      sameSite: isProduction ? 'none' : 'lax',
      secure: isProduction,
      maxAge: 24 * 60 * 60 * 1000,
    });

    res.status(200).json({
      success: true,
      user: { id: user._id, name: user.name, email: user.email }
    });

  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// 3. SESSION CHECK ROUTE
app.get('/api/auth/me', requireDb, async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) {
      return res.status(401).json({ success: false, message: 'Not authenticated' });
    }

    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await User.findById(decoded.id);
    if (!user) {
      return res.status(401).json({ success: false, message: 'User not found' });
    }

    res.status(200).json({
      success: true,
      user: { id: user._id, name: user.name, email: user.email }
    });
  } catch (error) {
    res.status(401).json({ success: false, message: 'Invalid or expired session' });
  }
});

// 4. LOGOUT ROUTE
app.post('/api/auth/logout', (_req, res) => {
  res.clearCookie('token', {
    httpOnly: true,
    sameSite: isProduction ? 'none' : 'lax',
    secure: isProduction,
  });
  res.status(200).json({ success: true, message: 'Logged out successfully' });
});

// 🛠️ FIX 4: Conditional listener for local development vs Vercel Serverless environment
if (process.env.NODE_ENV !== 'production') {
  const PORT = 5000;
  app.listen(PORT, () => console.log(`Backend server running on port ${PORT}`));
}

// 🛠️ FIX 5: Export the app instance for Vercel
module.exports = app;
