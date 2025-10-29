const express = require('express');
const Stripe = require('stripe');
const cors = require('cors');
require('dotenv').config();

const app = express();
// Note: STRIPE_SECRET_KEY is loaded from Vercel Environment Variables
const stripe = Stripe(process.env.STRIPE_SECRET_KEY);

// In-memory store (use a real database in production)
const userSessions = new Map();

// Generate random session token (used in /verify-payment)
function generateSessionToken() {
  return 'session_' + Math.random().toString(36).substr(2, 16) + Date.now().toString(36);
}

// --- Middleware and Security ---

// Input Validation Middleware (Phase 7)
function validateSessionToken(req, res, next) {
  const { sessionToken } = req.body;
  if (!sessionToken || typeof sessionToken !== 'string' || !sessionToken.startsWith('session_')) {
    return res.status(400).json({ error: 'Invalid session token format' });
  }
  next();
}

// Rate Limiting (Phase 7 - Simple in-memory rate limiter)
const rateLimit = new Map();
app.use((req, res, next) => {
  const ip = req.ip;
  const now = Date.now();
  const windowStart = now - 60000; // 1 minute window
  
  // Clean old entries (simplified for this context)
  for (const [key, timestamp] of Array.from(rateLimit.entries())) {
    if (timestamp < windowStart) rateLimit.delete(key);
  }
  
  // Check rate limit
  const requests = Array.from(rateLimit.entries())
    .filter(([key, timestamp]) => key.startsWith(ip) && timestamp > windowStart)
    .length;
  
  if (requests > 20) { // Limit adjusted slightly higher for testing robustness
    return res.status(429).json({ error: 'Too many requests' });
  }
  
  rateLimit.set(`${ip}-${now}`, now);
  next();
});


// Core Middleware
app.use(cors());
// Stripe webhook route needs raw body parser, so we use express.json() for all others
app.use((req, res, next) => {
  if (req.originalUrl === '/webhook') {
    next(); // Skip JSON body parsing for the webhook route
  } else {
    express.json()(req, res, next);
  }
});

// --- Endpoints (Phase 3) ---

// Endpoint 1: Create Checkout Session
app.post('/create-checkout-session', async (req, res) => {
  try {
    const session = await stripe.checkout.sessions.create({
      mode: 'subscription',
      payment_method_types: ['card'],
      line_items: [
        {
          price: process.env.STRIPE_PRICE_ID, // Loaded from Vercel
          quantity: 1,
        },
      ],
      success_url: `${process.env.FRONTEND_URL}/success?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${process.env.FRONTEND_URL}/cancel`,
    });

    res.json({ sessionId: session.id });
  } catch (error) {
    console.error('Error creating checkout session:', error);
    res.status(500).json({ error: error.message });
  }
});

// Endpoint 2: Handle Successful Payment & Create Session
app.post('/verify-payment', async (req, res) => {
  try {
    const { sessionId } = req.body;

    const session = await stripe.checkout.sessions.retrieve(sessionId, {
      expand: ['subscription', 'customer'],
    });

    if (session.payment_status !== 'paid') {
      return res.status(402).json({ error: 'Payment not completed' });
    }

    const subscription = await stripe.subscriptions.retrieve(
      session.subscription.id
    );

    if (subscription.status !== 'active' && subscription.status !== 'trialing') {
      return res.status(402).json({ error: 'Subscription not active' });
    }

    const sessionToken = generateSessionToken();
    const userData = {
      stripeCustomerId: session.customer.id,
      stripeSubscriptionId: session.subscription.id,
      createdAt: Date.now(),
      lastVerified: Date.now(),
    };

    userSessions.set(sessionToken, userData);

    // Session expires (24 hours)
    setTimeout(() => {
      userSessions.delete(sessionToken);
    }, 24 * 60 * 60 * 1000);

    res.json({ 
      access: true, 
      sessionToken,
      message: 'Access granted!' 
    });

  } catch (error) {
    console.error('Error verifying payment:', error);
    res.status(500).json({ error: error.message });
  }
});

// Endpoint 3: Verify Access (The "Bouncer")
app.post('/verify-access', validateSessionToken, async (req, res) => {
  try {
    const { sessionToken } = req.body;

    const userData = userSessions.get(sessionToken);
    if (!userData) {
      return res.json({ access: false, reason: 'Invalid session' });
    }

    // Check session age (24 hours)
    if (Date.now() - userData.createdAt > 24 * 60 * 60 * 1000) {
      userSessions.delete(sessionToken);
      return res.json({ access: false, reason: 'Session expired' });
    }

    // Check with Stripe if subscription is still active (every hour)
    if (Date.now() - userData.lastVerified > 60 * 60 * 1000) { 
      const subscription = await stripe.subscriptions.retrieve(
        userData.stripeSubscriptionId
      );
      
      if (subscription.status !== 'active' && subscription.status !== 'trialing') {
        userSessions.delete(sessionToken);
        return res.json({ access: false, reason: 'Subscription canceled' });
      }
      
      // Update last verified time
      userData.lastVerified = Date.now();
      userSessions.set(sessionToken, userData);
    }

    res.json({ access: true });

  } catch (error) {
    console.error('Error verifying access:', error);
    res.json({ access: false, reason: 'Verification error' });
  }
});


// Endpoint 4: Webhook for Real-time Updates (Critical!)
app.post('/webhook', express.raw({type: 'application/json'}), async (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;

  try {
    // Note: STRIPE_WEBHOOK_SECRET is loaded from Vercel Environment Variables
    event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    console.error('Webhook signature verification failed:', err.message);
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }

  // Handle subscription events
  switch (event.type) {
    case 'customer.subscription.deleted':
    case 'customer.subscription.updated':
      const subscription = event.data.object;
      
      // Find and remove/invalidate user sessions for this subscription
      for (const [token, userData] of userSessions.entries()) {
        if (userData.stripeSubscriptionId === subscription.id) {
          if (subscription.status !== 'active' && subscription.status !== 'trialing') {
            userSessions.delete(token);
            console.log(`Invalidated session for subscription: ${subscription.id}`);
          }
        }
      }
      break;
  }

  res.json({received: true});
});


// Start Server (Port is configured by Vercel)
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
