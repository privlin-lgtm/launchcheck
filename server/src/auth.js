// Login tokens: sign and verify the JWT, the cookie that carries it, and requireAuth for protected routes.
import jwt from 'jsonwebtoken';

// Fail at startup, loudly, if the signing key is missing or too short to be safe.
// Same rule as DATABASE_URL: never fall back to a default secret.
if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  throw new Error(
    'JWT_SECRET is not set or shorter than 32 characters. ' +
      'Locally: add it to server/.env. On Render: check the service Environment (render.yaml generates it).',
  );
}
const secret = process.env.JWT_SECRET;

// Name of the cookie that carries the login token.
export const COOKIE_NAME = 'token';

// How long a login lasts. The token and the cookie expire together.
const SESSION_DAYS = 7;

// The cookie flags are the security of the whole login:
// httpOnly: page JavaScript cannot read the token, so an XSS bug cannot steal it.
// secure: sent only over HTTPS (browsers make an exception for http://localhost).
// sameSite strict: never sent on requests started by another site, which blocks CSRF.
// path /api: the browser sends it only to the API, not with every page and asset.
export const cookieOptions = {
  httpOnly: true,
  secure: true,
  sameSite: 'strict',
  path: '/api',
  maxAge: SESSION_DAYS * 24 * 60 * 60 * 1000,
};

// Create a signed token that says "this request comes from user <id>".
export function signToken(userId) {
  return jwt.sign({ sub: userId }, secret, { algorithm: 'HS256', expiresIn: `${SESSION_DAYS}d` });
}

// The user id from the request's login cookie, or null if there is no valid token.
export function userIdFrom(req) {
  const token = req.cookies?.[COOKIE_NAME];
  if (!token) return null;
  try {
    // Pinning the algorithm stops a forged token from choosing a weaker one.
    return jwt.verify(token, secret, { algorithms: ['HS256'] }).sub;
  } catch {
    // Expired or tampered token: treat it exactly like no token.
    return null;
  }
}

// Middleware for every route that needs a logged-in user.
// On success it sets req.userId; every query in those routes must filter by it,
// so a user can only ever read or change their own rows.
export function requireAuth(req, res, next) {
  req.userId = userIdFrom(req);
  if (!req.userId) return res.status(401).json({ error: 'Not logged in' });
  next();
}
