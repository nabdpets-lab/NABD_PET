import crypto from 'crypto';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import fs from 'fs';
import path from 'path';
import { INITIAL_SEED_DATA } from './src/data/seedData.ts';
import type {
  AdminAuthRecord,
  BookingStatus,
  CartItem,
  CenterSettings,
  DatabaseState,
  EstablishmentTask,
  OrderStatus,
  Product,
  ServiceBooking,
  ServiceType,
  StoreOrder,
  TravelCase,
  TravelStage,
} from './src/types.ts';

const PORT = Number(process.env.PORT) || 3000;
const DATA_DIR = process.env.DATA_DIR
  ? path.resolve(process.env.DATA_DIR)
  : path.resolve(process.cwd(), 'data');
const SITE_URL = (process.env.SITE_URL || '').trim().replace(/\/+$/, '');
const DB_FILE = path.join(DATA_DIR, 'nabd-pet-db.json');

// Ephemeral in-memory fallback signing key if SESSION_SECRET is unset
const SESSION_SECRET =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim().length > 0
    ? process.env.SESSION_SECRET.trim()
    : crypto.randomBytes(32).toString('hex');

const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
const revokedTokens = new Set<string>();
const loginAttempts = new Map<string, { count: number; resetAt: number }>();

function hashPasswordScrypt(password: string, saltHex: string): Buffer {
  return crypto.scryptSync(password, saltHex, 64);
}

function timingSafeCompareStr(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a).digest();
  const hashB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function verifyPasswordAgainstRecord(password: string, record: AdminAuthRecord): boolean {
  const derived = hashPasswordScrypt(password, record.salt);
  const stored = Buffer.from(record.hash, 'hex');
  if (derived.length !== stored.length) return false;
  return crypto.timingSafeEqual(derived, stored);
}

function createSessionToken(): string {
  const payload = Buffer.from(
    JSON.stringify({
      role: 'owner',
      jti: crypto.randomBytes(16).toString('hex'),
      exp: Date.now() + SESSION_TTL_MS,
    })
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

function verifySessionToken(token: string): boolean {
  if (!token || revokedTokens.has(token)) return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [payload, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  if (!timingSafeCompareStr(sig, expectedSig)) return false;
  try {
    const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf-8')) as {
      role?: string;
      exp?: number;
    };
    return decoded.role === 'owner' && typeof decoded.exp === 'number' && decoded.exp > Date.now();
  } catch {
    return false;
  }
}

function ensureDb(): DatabaseState {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(DB_FILE)) {
    fs.writeFileSync(DB_FILE, JSON.stringify(INITIAL_SEED_DATA, null, 2), 'utf-8');
    return structuredClone(INITIAL_SEED_DATA);
  }
  try {
    const raw = fs.readFileSync(DB_FILE, 'utf-8');
    const parsed = JSON.parse(raw) as DatabaseState;
    if (!parsed.products || !Array.isArray(parsed.products) || parsed.schemaVersion !== 2) {
      throw new Error('Migrate to schema v2');
    }
    return parsed;
  } catch {
    fs.writeFileSync(DB_FILE, JSON.stringify(INITIAL_SEED_DATA, null, 2), 'utf-8');
    return structuredClone(INITIAL_SEED_DATA);
  }
}

function saveDb(state: DatabaseState): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  fs.writeFileSync(DB_FILE, JSON.stringify(state, null, 2), 'utf-8');
}

function getEnvAdminPasscode(): string {
  return (process.env.ADMIN_PASSCODE || '').trim();
}

function requireOwnerAuth(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'غير مصرح — يلزم تسجيل دخول المالك' });
    return;
  }
  const token = authHeader.slice(7).trim();
  if (!verifySessionToken(token)) {
    res.status(401).json({ error: 'انتهت صلاحية الجلسة أو الرمز غير صالح' });
    return;
  }
  next();
}

function stripAuthFromDb(db: DatabaseState): Omit<DatabaseState, 'adminAuth'> {
  const { adminAuth: _hidden, ...rest } = db;
  return rest;
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });
  app.use(express.json({ limit: '5mb' }));

  // Health check for hosting platforms
  app.get('/healthz', (_req, res) => {
    res.type('text').send('ok');
  });

  // SEO: robots.txt and sitemap.xml
  app.get('/robots.txt', (req, res) => {
    const base = SITE_URL || `${req.protocol}://${req.get('host')}`;
    res
      .type('text/plain')
      .send(`User-agent: *\nAllow: /\nDisallow: /api/\n\nSitemap: ${base}/sitemap.xml\n`);
  });
  app.get('/sitemap.xml', (req, res) => {
    const base = SITE_URL || `${req.protocol}://${req.get('host')}`;
    const today = new Date().toISOString().slice(0, 10);
    res
      .type('application/xml')
      .send(
        `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n  <url><loc>${base}/</loc><lastmod>${today}</lastmod><changefreq>weekly</changefreq><priority>1.0</priority></url>\n</urlset>\n`
      );
  });

  // Auth status (never exposes secrets or hashes)
  app.get('/api/auth/status', (req, res) => {
    const db = ensureDb();
    const envPass = getEnvAdminPasscode();
    const setupRequired = !envPass && !db.adminAuth;
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const authenticated = Boolean(token && verifySessionToken(token));
    res.json({ setupRequired, authenticated });
  });

  // One-time first-run owner claim (locked permanently once claimed or when ADMIN_PASSCODE is set)
  app.post('/api/auth/claim', (req, res) => {
    const db = ensureDb();
    const envPass = getEnvAdminPasscode();
    if (envPass || db.adminAuth) {
      res.status(403).json({ error: 'تم تفعيل حماية المالك مسبقاً' });
      return;
    }
    const password = typeof req.body?.password === 'string' ? req.body.password.trim() : '';
    if (password.length < 8 || password.length > 128) {
      res.status(400).json({ error: 'يجب أن تتكون كلمة المرور من 8 أحرف على الأقل' });
      return;
    }
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = hashPasswordScrypt(password, salt).toString('hex');
    db.adminAuth = {
      salt,
      hash,
      claimedAt: new Date().toISOString(),
    };
    saveDb(db);
    const token = createSessionToken();
    res.status(201).json({ token });
  });

  // Owner login
  app.post('/api/auth/login', (req, res) => {
    const clientIp = req.ip || 'unknown';
    const now = Date.now();
    const record = loginAttempts.get(clientIp);
    if (record && record.resetAt > now && record.count >= 8) {
      res.status(429).json({ error: 'تم تجاوز عدد المحاولات المسموح، انتظر قليلاً ثم أعد المحاولة' });
      return;
    }

    const db = ensureDb();
    const envPass = getEnvAdminPasscode();
    const password = typeof req.body?.password === 'string' ? req.body.password.trim() : '';
    if (!password) {
      res.status(400).json({ error: 'يرجى إدخال كلمة المرور' });
      return;
    }

    let valid = false;
    if (envPass) {
      valid = timingSafeCompareStr(password, envPass);
    } else if (db.adminAuth) {
      valid = verifyPasswordAgainstRecord(password, db.adminAuth);
    } else {
      res.status(400).json({ error: 'لم يتم تعيين كلمة مرور المالك بعد' });
      return;
    }

    if (!valid) {
      const current = record && record.resetAt > now ? record : { count: 0, resetAt: now + 5 * 60 * 1000 };
      current.count += 1;
      loginAttempts.set(clientIp, current);
      res.status(401).json({ error: 'كلمة المرور غير صحيحة' });
      return;
    }

    loginAttempts.delete(clientIp);
    const token = createSessionToken();
    res.json({ token });
  });

  app.post('/api/auth/logout', (req, res) => {
    const authHeader = req.headers.authorization || '';
    if (authHeader.startsWith('Bearer ')) {
      revokedTokens.add(authHeader.slice(7).trim());
    }
    res.json({ ok: true });
  });

  // Public Storefront Bootstrap (only public products and center contact settings — NO customer PII or admin tasks)
  app.get('/api/public/bootstrap', (_req, res) => {
    const db = ensureDb();
    res.json({
      products: db.products,
      settings: db.settings,
    });
  });

  // Public Customer Order Submission (strict server-side validation, cannot set completed status)
  app.post('/api/public/orders', (req, res) => {
    const db = ensureDb();
    const body = req.body as Partial<StoreOrder>;
    const customerName = typeof body.customerName === 'string' ? body.customerName.trim() : '';
    const phone = typeof body.phone === 'string' ? body.phone.trim() : '';
    const address = typeof body.address === 'string' ? body.address.trim() : '';
    const deliveryType = body.deliveryType === 'pickup' ? 'pickup' : 'delivery';
    const notes = typeof body.notes === 'string' ? body.notes.trim().slice(0, 500) : undefined;

    if (!customerName || !phone || (deliveryType === 'delivery' && !address)) {
      res.status(400).json({ error: 'بيانات العميل والتوصيل غير مكتملة' });
      return;
    }
    if (!Array.isArray(body.items) || body.items.length === 0 || body.items.length > 50) {
      res.status(400).json({ error: 'قائمة الطلب غير صالحة' });
      return;
    }

    const sanitizedItems: CartItem[] = [];
    for (const rawItem of body.items) {
      const product = db.products.find((p) => p.id === rawItem?.productId);
      const qty = Math.floor(Number(rawItem?.quantity) || 0);
      if (!product || qty <= 0 || qty > product.stock) {
        res.status(400).json({ error: 'أحد الأصناف غير متوفر بالكمية المطلوبة' });
        return;
      }
      sanitizedItems.push({
        productId: product.id,
        name: product.name,
        quantity: qty,
        image: product.image,
        unitLabel: product.unitLabel,
        brand: product.brand,
      });
    }

    for (const item of sanitizedItems) {
      const product = db.products.find((p) => p.id === item.productId);
      if (product) {
        product.stock = Math.max(0, product.stock - item.quantity);
      }
    }

    const totalItems = sanitizedItems.reduce((sum, i) => sum + i.quantity, 0);
    const nextNum = 101 + db.orders.length;
    const order: StoreOrder = {
      id: `ord-${Date.now()}`,
      orderNumber: `NP-2026-${nextNum}`,
      customerName: customerName.slice(0, 120),
      phone: phone.slice(0, 40),
      address: deliveryType === 'pickup' ? 'استلام مباشر من المركز' : address.slice(0, 240),
      deliveryType,
      items: sanitizedItems,
      totalItems,
      status: 'new',
      notes,
      createdAt: new Date().toISOString(),
    };

    db.orders.unshift(order);
    saveDb(db);
    res.status(201).json({ order, products: db.products });
  });

  // Public Customer Service Booking Submission (forces status: 'pending')
  app.post('/api/public/bookings', (req, res) => {
    const db = ensureDb();
    const body = req.body as Partial<ServiceBooking>;
    const allowedServices: ServiceType[] = ['grooming', 'hotel', 'travel', 'nutrition'];
    const serviceType = allowedServices.includes(body.serviceType as ServiceType)
      ? (body.serviceType as ServiceType)
      : 'grooming';
    const ownerName = typeof body.ownerName === 'string' ? body.ownerName.trim() : '';
    const phone = typeof body.phone === 'string' ? body.phone.trim() : '';
    const petName = typeof body.petName === 'string' ? body.petName.trim() : '';
    const petSpecies = body.petSpecies === 'dog' ? 'dog' : 'cat';

    if (!ownerName || !phone || !petName) {
      res.status(400).json({ error: 'بيانات الحجز غير مكتملة' });
      return;
    }

    const nextNum = 101 + db.bookings.length;
    const booking: ServiceBooking = {
      id: `bkg-${Date.now()}`,
      bookingNumber: `BK-${nextNum}`,
      serviceType,
      ownerName: ownerName.slice(0, 120),
      phone: phone.slice(0, 40),
      petName: petName.slice(0, 80),
      petSpecies,
      petBreed: typeof body.petBreed === 'string' ? body.petBreed.trim().slice(0, 80) : undefined,
      date: typeof body.date === 'string' ? body.date.slice(0, 20) : '2026-12-07',
      timeSlot: typeof body.timeSlot === 'string' ? body.timeSlot.slice(0, 10) : '14:00',
      checkOutDate:
        serviceType === 'hotel' && typeof body.checkOutDate === 'string'
          ? body.checkOutDate.slice(0, 20)
          : undefined,
      status: 'pending',
      notes: typeof body.notes === 'string' ? body.notes.trim().slice(0, 500) : undefined,
      createdAt: new Date().toISOString(),
    };

    db.bookings.unshift(booking);
    saveDb(db);
    res.status(201).json(booking);
  });

  // =========================================================================
  // OWNER-ONLY PROTECTED ROUTES (all require valid owner Bearer token)
  // =========================================================================

  app.get('/api/admin/bootstrap', requireOwnerAuth, (_req, res) => {
    const db = ensureDb();
    res.json(stripAuthFromDb(db));
  });

  app.post('/api/products', requireOwnerAuth, (req, res) => {
    const db = ensureDb();
    const payload = req.body as Omit<Product, 'id'>;
    const newProduct: Product = {
      ...payload,
      id: `prd-${Date.now()}`,
      stock: Math.max(0, Number(payload.stock) || 0),
      minStock: Math.max(0, Number(payload.minStock) || 3),
    };
    db.products.unshift(newProduct);
    saveDb(db);
    res.status(201).json(newProduct);
  });

  app.put('/api/products/:id', requireOwnerAuth, (req, res) => {
    const db = ensureDb();
    const idx = db.products.findIndex((p) => p.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'المنتج غير موجود' });
      return;
    }
    const updated: Product = {
      ...db.products[idx],
      ...req.body,
      id: db.products[idx].id,
      stock: Math.max(0, Number(req.body.stock ?? db.products[idx].stock)),
      minStock: Math.max(0, Number(req.body.minStock ?? db.products[idx].minStock)),
    };
    db.products[idx] = updated;
    saveDb(db);
    res.json(updated);
  });

  app.delete('/api/products/:id', requireOwnerAuth, (req, res) => {
    const db = ensureDb();
    db.products = db.products.filter((p) => p.id !== req.params.id);
    saveDb(db);
    res.json({ ok: true });
  });

  app.post('/api/admin/orders', requireOwnerAuth, (req, res) => {
    const db = ensureDb();
    const body = req.body as Omit<StoreOrder, 'id' | 'orderNumber' | 'createdAt'>;
    if (!Array.isArray(body.items) || body.items.length === 0) {
      res.status(400).json({ error: 'لا توجد أصناف في الإيصال' });
      return;
    }
    const nextNum = 101 + db.orders.length;
    const order: StoreOrder = {
      ...body,
      id: `ord-${Date.now()}`,
      orderNumber: `NP-2026-${nextNum}`,
      createdAt: new Date().toISOString(),
    };

    for (const item of order.items) {
      const product = db.products.find((p) => p.id === item.productId);
      if (product) {
        product.stock = Math.max(0, product.stock - item.quantity);
      }
    }

    db.orders.unshift(order);
    saveDb(db);
    res.status(201).json({ order, products: db.products });
  });

  app.patch('/api/orders/:id', requireOwnerAuth, (req, res) => {
    const db = ensureDb();
    const order = db.orders.find((o) => o.id === req.params.id);
    if (!order) {
      res.status(404).json({ error: 'الطلب غير موجود' });
      return;
    }
    const allowed: OrderStatus[] = ['new', 'preparing', 'completed', 'cancelled'];
    if (allowed.includes(req.body?.status)) {
      order.status = req.body.status;
    }
    saveDb(db);
    res.json(order);
  });

  app.post('/api/admin/bookings', requireOwnerAuth, (req, res) => {
    const db = ensureDb();
    const body = req.body as Omit<ServiceBooking, 'id' | 'bookingNumber' | 'createdAt'>;
    const nextNum = 101 + db.bookings.length;
    const booking: ServiceBooking = {
      ...body,
      id: `bkg-${Date.now()}`,
      bookingNumber: `BK-${nextNum}`,
      createdAt: new Date().toISOString(),
    };
    db.bookings.unshift(booking);
    saveDb(db);
    res.status(201).json(booking);
  });

  app.patch('/api/bookings/:id', requireOwnerAuth, (req, res) => {
    const db = ensureDb();
    const booking = db.bookings.find((b) => b.id === req.params.id);
    if (!booking) {
      res.status(404).json({ error: 'الحجز غير موجود' });
      return;
    }
    const allowed: BookingStatus[] = ['pending', 'confirmed', 'in-progress', 'completed', 'cancelled'];
    if (allowed.includes(req.body?.status)) {
      booking.status = req.body.status;
    }
    saveDb(db);
    res.json(booking);
  });

  app.post('/api/travel-cases', requireOwnerAuth, (req, res) => {
    const db = ensureDb();
    const body = req.body as Omit<TravelCase, 'id' | 'caseNumber'>;
    const nextNum = String(db.travelCases.length + 1).padStart(3, '0');
    const newCase: TravelCase = {
      ...body,
      id: `trv-${Date.now()}`,
      caseNumber: `TRV-${nextNum}`,
    };
    db.travelCases.unshift(newCase);
    saveDb(db);
    res.status(201).json(newCase);
  });

  app.patch('/api/travel-cases/:id', requireOwnerAuth, (req, res) => {
    const db = ensureDb();
    const tc = db.travelCases.find((c) => c.id === req.params.id);
    if (!tc) {
      res.status(404).json({ error: 'الملف غير موجود' });
      return;
    }
    const allowedStages: TravelStage[] = ['intake', 'medical', 'crate', 'permit', 'ready'];
    if (allowedStages.includes(req.body?.stage)) {
      tc.stage = req.body.stage;
    }
    if (typeof req.body?.rabiesVaccineValid === 'boolean') {
      tc.rabiesVaccineValid = req.body.rabiesVaccineValid;
    }
    if (typeof req.body?.titerTestDone === 'boolean') {
      tc.titerTestDone = req.body.titerTestDone;
    }
    saveDb(db);
    res.json(tc);
  });

  app.post('/api/tasks', requireOwnerAuth, (req, res) => {
    const db = ensureDb();
    const body = req.body as Omit<EstablishmentTask, 'id'>;
    const task: EstablishmentTask = {
      phase: String(body.phase || '01. استلام البضائع وجرد الأرفف').slice(0, 120),
      title: String(body.title || '').slice(0, 200),
      ownerRole: String(body.ownerRole || 'مدير المركز').slice(0, 80),
      completed: Boolean(body.completed),
      id: `tsk-${Date.now()}`,
    };
    db.tasks.push(task);
    saveDb(db);
    res.status(201).json(task);
  });

  app.patch('/api/tasks/:id', requireOwnerAuth, (req, res) => {
    const db = ensureDb();
    const task = db.tasks.find((t) => t.id === req.params.id);
    if (!task) {
      res.status(404).json({ error: 'المهمة غير موجودة' });
      return;
    }
    if (typeof req.body?.completed === 'boolean') {
      task.completed = req.body.completed;
    }
    saveDb(db);
    res.json(task);
  });

  app.put('/api/settings', requireOwnerAuth, (req, res) => {
    const db = ensureDb();
    const patch = req.body as Partial<CenterSettings>;
    db.settings = {
      centerName:
        typeof patch.centerName === 'string' && patch.centerName.trim()
          ? patch.centerName.trim().slice(0, 140)
          : db.settings.centerName,
      phone:
        typeof patch.phone === 'string' && patch.phone.trim()
          ? patch.phone.trim().slice(0, 40)
          : db.settings.phone,
      whatsapp:
        typeof patch.whatsapp === 'string' && patch.whatsapp.trim()
          ? patch.whatsapp.trim().slice(0, 40)
          : db.settings.whatsapp,
      facebook:
        typeof patch.facebook === 'string' && patch.facebook.trim()
          ? patch.facebook.trim().slice(0, 80)
          : db.settings.facebook,
      instagram:
        typeof patch.instagram === 'string' && patch.instagram.trim()
          ? patch.instagram.trim().slice(0, 80)
          : db.settings.instagram,
      hoursLabel:
        typeof patch.hoursLabel === 'string' && patch.hoursLabel.trim()
          ? patch.hoursLabel.trim().slice(0, 120)
          : db.settings.hoursLabel,
    };
    saveDb(db);
    res.json(db.settings);
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(
      express.static(distPath, {
        index: false,
        maxAge: '7d',
        setHeaders: (res, filePath) => {
          if (filePath.endsWith('.html')) res.setHeader('Cache-Control', 'no-cache');
        },
      })
    );
    app.get('*', (req, res) => {
      const base = SITE_URL || `${req.protocol}://${req.get('host')}`;
      const html = fs
        .readFileSync(path.join(distPath, 'index.html'), 'utf-8')
        .replaceAll('%SITE_URL%', base);
      res.type('html').send(html);
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Nabd Pet server listening on http://localhost:${PORT}`);
  });
}

startServer();
