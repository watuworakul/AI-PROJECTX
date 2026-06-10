require('dotenv').config();
const express = require('express');
const cors    = require('cors');
const bcrypt  = require('bcryptjs');
const jwt     = require('jsonwebtoken');
const path    = require('path');
const multer  = require('multer');
const XLSX    = require('xlsx');
const { getPool, sql } = require('./db');

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 20 * 1024 * 1024 } });

const app  = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname)));

// ── middleware: verify JWT ────────────────────────────────────
function authMiddleware(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer '))
    return res.status(401).json({ message: 'ไม่มี token กรุณาเข้าสู่ระบบ' });

  try {
    req.user = jwt.verify(header.split(' ')[1], process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ message: 'Token ไม่ถูกต้องหรือหมดอายุ' });
  }
}

function adminMiddleware(req, res, next) {
  if (!req.user?.isAdmin)
    return res.status(403).json({ message: 'สิทธิ์ไม่เพียงพอ' });
  next();
}

const VALID_USER_TYPES = ['Salesperson', 'Manager', 'Super-user', 'Administrator'];

// ── POST /api/auth/register ───────────────────────────────────
app.post('/api/auth/register', async (req, res) => {
  const { firstName, lastName, email, password, userType = 'Salesperson', areaID = null } = req.body;
  if (!firstName || !lastName || !email || !password)
    return res.status(400).json({ message: 'กรุณากรอกข้อมูลให้ครบถ้วน' });
  if (password.length < 8)
    return res.status(400).json({ message: 'รหัสผ่านต้องมีอย่างน้อย 8 ตัวอักษร' });
  if (!VALID_USER_TYPES.includes(userType))
    return res.status(400).json({ message: 'UserType ไม่ถูกต้อง' });

  try {
    const salt = await bcrypt.genSalt(10);
    const hash = await bcrypt.hash(password, salt);

    const pool   = await getPool();
    const result = await pool.request()
      .input('FirstName',    sql.NVarChar(100), firstName)
      .input('LastName',     sql.NVarChar(100), lastName)
      .input('Email',        sql.NVarChar(255), email)
      .input('PasswordHash', sql.NVarChar(256), hash)
      .input('PasswordSalt', sql.NVarChar(128), salt)
      .input('UserType',     sql.NVarChar(20),  userType)
      .input('AreaID',       sql.NVarChar(50),  areaID)
      .execute('sp_Users_Create');

    const newUserID = result.recordset[0].NewUserID;

    await pool.request()
      .input('UserID', sql.Int, newUserID)
      .input('Action', sql.NVarChar(100), 'REGISTER')
      .input('Detail', sql.NVarChar(sql.MAX), `สมัครสมาชิกใหม่ email: ${email}`)
      .input('IPAddress', sql.NVarChar(45), req.ip)
      .execute('sp_AuditLogs_Create');

    res.status(201).json({ message: 'สมัครสมาชิกสำเร็จ', userID: newUserID });
  } catch (err) {
    if (err.message?.includes('Email นี้ถูกใช้งานแล้ว'))
      return res.status(409).json({ message: 'Email นี้ถูกใช้งานแล้ว' });
    console.error('[register]', err);
    res.status(500).json({ message: 'เกิดข้อผิดพลาดภายในเซิร์ฟเวอร์' });
  }
});

// ── POST /api/auth/login ──────────────────────────────────────
app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ message: 'กรุณากรอก Email และรหัสผ่าน' });

  try {
    const pool   = await getPool();
    const result = await pool.request()
      .input('Email', sql.NVarChar(255), email)
      .execute('sp_Users_GetByEmail');

    const user = result.recordset[0];
    if (!user)
      return res.status(401).json({ message: 'Email หรือรหัสผ่านไม่ถูกต้อง' });
    if (!user.IsActive)
      return res.status(403).json({ message: 'บัญชีนี้ถูกระงับการใช้งาน' });

    const match = await bcrypt.compare(password, user.PasswordHash);
    if (!match)
      return res.status(401).json({ message: 'Email หรือรหัสผ่านไม่ถูกต้อง' });

    // ตรวจสอบ admin: ชื่อ "admin" หรือมี Role = Admin
    const rolesRes = await pool.request()
      .input('UserID', sql.Int, user.UserID)
      .execute('sp_UserRoles_GetByUser');
    const hasAdminRole = rolesRes.recordset.some(r => r.RoleName === 'Admin');
    const isAdmin = hasAdminRole || user.FirstName.toLowerCase() === 'admin';

    const token = jwt.sign(
      { userID: user.UserID, email: user.Email, isAdmin, userType: user.UserType, areaID: user.AreaID },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN }
    );

    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
    await pool.request()
      .input('UserID',    sql.Int,          user.UserID)
      .input('Token',     sql.NVarChar(512), token)
      .input('IPAddress', sql.NVarChar(45),  req.ip)
      .input('UserAgent', sql.NVarChar(512), req.headers['user-agent'] || '')
      .input('ExpiresAt', sql.DateTime2,     expiresAt)
      .execute('sp_Sessions_Create');

    await pool.request()
      .input('UserID', sql.Int, user.UserID)
      .execute('sp_Users_UpdateLastLogin');

    await pool.request()
      .input('UserID',    sql.Int,          user.UserID)
      .input('Action',    sql.NVarChar(100), 'LOGIN')
      .input('Detail',    sql.NVarChar(sql.MAX), `เข้าสู่ระบบสำเร็จ`)
      .input('IPAddress', sql.NVarChar(45),  req.ip)
      .execute('sp_AuditLogs_Create');

    res.json({
      message: 'เข้าสู่ระบบสำเร็จ',
      token,
      isAdmin,
      user: {
        userID:    user.UserID,
        firstName: user.FirstName,
        lastName:  user.LastName,
        email:     user.Email,
        userType:  user.UserType,
        areaID:    user.AreaID,
      },
    });
  } catch (err) {
    console.error('[login]', err);
    res.status(500).json({ message: 'เกิดข้อผิดพลาดภายในเซิร์ฟเวอร์' });
  }
});

// ── POST /api/auth/logout ─────────────────────────────────────
app.post('/api/auth/logout', authMiddleware, async (req, res) => {
  const token = req.headers.authorization.split(' ')[1];
  try {
    const pool = await getPool();
    await pool.request()
      .input('Token', sql.NVarChar(512), token)
      .execute('sp_Sessions_Revoke');

    res.json({ message: 'ออกจากระบบเรียบร้อย' });
  } catch (err) {
    console.error('[logout]', err);
    res.status(500).json({ message: 'เกิดข้อผิดพลาดภายในเซิร์ฟเวอร์' });
  }
});

// ── GET /api/auth/me ──────────────────────────────────────────
app.get('/api/auth/me', authMiddleware, async (req, res) => {
  try {
    const pool   = await getPool();
    const result = await pool.request()
      .input('UserID', sql.Int, req.user.userID)
      .execute('sp_Users_GetByID');

    const user = result.recordset[0];
    if (!user) return res.status(404).json({ message: 'ไม่พบผู้ใช้' });

    res.json({
      userID:          user.UserID,
      firstName:       user.FirstName,
      lastName:        user.LastName,
      email:           user.Email,
      isEmailVerified: user.IsEmailVerified,
      createdAt:       user.CreatedAt,
      lastLoginAt:     user.LastLoginAt,
    });
  } catch (err) {
    console.error('[me]', err);
    res.status(500).json({ message: 'เกิดข้อผิดพลาดภายในเซิร์ฟเวอร์' });
  }
});

// ── POST /api/auth/forgot-password ───────────────────────────
app.post('/api/auth/forgot-password', async (req, res) => {
  const { email } = req.body;
  if (!email) return res.status(400).json({ message: 'กรุณาระบุ Email' });

  try {
    const pool   = await getPool();
    const result = await pool.request()
      .input('Email', sql.NVarChar(255), email.trim().toLowerCase())
      .execute('sp_Users_GetByEmail');

    const user = result.recordset[0];
    if (!user) return res.status(404).json({ message: 'ไม่พบ Email นี้ในระบบ' });

    const salt = await bcrypt.genSalt(10);
    const hash = await bcrypt.hash('4444', salt);

    await pool.request()
      .input('UserID',       sql.Int,          user.UserID)
      .input('PasswordHash', sql.NVarChar(256), hash)
      .input('PasswordSalt', sql.NVarChar(128), salt)
      .execute('sp_Users_UpdatePassword');

    await pool.request()
      .input('UserID',    sql.Int,          user.UserID)
      .input('Action',    sql.NVarChar(100), 'RESET_PASSWORD')
      .input('Detail',    sql.NVarChar(sql.MAX), 'รีเซ็ตรหัสผ่านเป็นค่าเริ่มต้น')
      .input('IPAddress', sql.NVarChar(45),  req.ip)
      .execute('sp_AuditLogs_Create');

    res.json({ message: 'รีเซ็ตรหัสผ่านสำเร็จ' });
  } catch (err) {
    console.error('[forgot-password]', err);
    res.status(500).json({ message: 'เกิดข้อผิดพลาดภายในเซิร์ฟเวอร์' });
  }
});

// ── PATCH /api/user/change-password ──────────────────────────
app.patch('/api/user/change-password', authMiddleware, async (req, res) => {
  const { oldPassword, newPassword } = req.body;
  if (!oldPassword || !newPassword)
    return res.status(400).json({ message: 'กรุณากรอกข้อมูลให้ครบถ้วน' });
  if (newPassword.length < 8)
    return res.status(400).json({ message: 'รหัสผ่านใหม่ต้องมีอย่างน้อย 8 ตัวอักษร' });

  try {
    const pool   = await getPool();
    const result = await pool.request()
      .input('UserID', sql.Int, req.user.userID)
      .execute('sp_Users_GetByID');

    const user = result.recordset[0];
    if (!user) return res.status(404).json({ message: 'ไม่พบผู้ใช้' });

    // ดึง hash เพิ่มเติม
    const r2 = await pool.request()
      .input('Email', sql.NVarChar(255), user.Email)
      .execute('sp_Users_GetByEmail');
    const match = await bcrypt.compare(oldPassword, r2.recordset[0].PasswordHash);
    if (!match)
      return res.status(401).json({ message: 'รหัสผ่านเดิมไม่ถูกต้อง' });

    const salt = await bcrypt.genSalt(10);
    const hash = await bcrypt.hash(newPassword, salt);

    await pool.request()
      .input('UserID',       sql.Int,          req.user.userID)
      .input('PasswordHash', sql.NVarChar(256), hash)
      .input('PasswordSalt', sql.NVarChar(128), salt)
      .execute('sp_Users_UpdatePassword');

    await pool.request()
      .input('UserID',    sql.Int,          req.user.userID)
      .input('Action',    sql.NVarChar(100), 'CHANGE_PASSWORD')
      .input('Detail',    sql.NVarChar(sql.MAX), 'เปลี่ยนรหัสผ่านสำเร็จ')
      .input('IPAddress', sql.NVarChar(45),  req.ip)
      .execute('sp_AuditLogs_Create');

    res.json({ message: 'เปลี่ยนรหัสผ่านสำเร็จ' });
  } catch (err) {
    console.error('[change-password]', err);
    res.status(500).json({ message: 'เกิดข้อผิดพลาดภายในเซิร์ฟเวอร์' });
  }
});

// ── GET /api/admin/users ──────────────────────────────────────
app.get('/api/admin/users', authMiddleware, adminMiddleware, async (req, res) => {
  try {
    const pool   = await getPool();
    const result = await pool.request()
      .input('PageNumber', sql.Int, 1)
      .input('PageSize',   sql.Int, 999)
      .execute('sp_Users_GetAll');

    res.json(result.recordset);
  } catch (err) {
    console.error('[admin/users]', err);
    res.status(500).json({ message: 'เกิดข้อผิดพลาดภายในเซิร์ฟเวอร์' });
  }
});

// ── PATCH /api/admin/users/:id/activate ──────────────────────
app.patch('/api/admin/users/:id/activate', authMiddleware, adminMiddleware, async (req, res) => {
  const userID = parseInt(req.params.id);
  try {
    const pool = await getPool();

    const cur = await pool.request()
      .input('UserID', sql.Int, userID)
      .execute('sp_Users_GetByID');
    if (!cur.recordset[0]) return res.status(404).json({ message: 'ไม่พบผู้ใช้' });
    const u = cur.recordset[0];

    await pool.request()
      .input('UserID',          sql.Int,          userID)
      .input('FirstName',       sql.NVarChar(100), u.FirstName)
      .input('LastName',        sql.NVarChar(100), u.LastName)
      .input('Email',           sql.NVarChar(255), u.Email)
      .input('UserType',        sql.NVarChar(20),  u.UserType)
      .input('AreaID',          sql.NVarChar(50),  u.AreaID)
      .input('IsActive',        sql.Bit,           1)
      .input('IsEmailVerified', sql.Bit,           u.IsEmailVerified)
      .execute('sp_Users_Update');

    await pool.request()
      .input('UserID',    sql.Int,          req.user.userID)
      .input('Action',    sql.NVarChar(100), 'ADMIN_ACTIVATE')
      .input('Detail',    sql.NVarChar(sql.MAX), `เปิดใช้งาน UserID: ${userID}`)
      .input('IPAddress', sql.NVarChar(45),  req.ip)
      .execute('sp_AuditLogs_Create');

    res.json({ message: 'เปิดใช้งานสำเร็จ' });
  } catch (err) {
    console.error('[admin/activate]', err);
    res.status(500).json({ message: 'เกิดข้อผิดพลาดภายในเซิร์ฟเวอร์' });
  }
});

// ── PATCH /api/admin/users/:id/deactivate ────────────────────
app.patch('/api/admin/users/:id/deactivate', authMiddleware, adminMiddleware, async (req, res) => {
  const userID = parseInt(req.params.id);
  if (userID === req.user.userID)
    return res.status(400).json({ message: 'ไม่สามารถระงับบัญชีของตัวเองได้' });
  try {
    const pool = await getPool();

    const cur = await pool.request()
      .input('UserID', sql.Int, userID)
      .execute('sp_Users_GetByID');
    if (!cur.recordset[0]) return res.status(404).json({ message: 'ไม่พบผู้ใช้' });
    const u = cur.recordset[0];

    await pool.request()
      .input('UserID',          sql.Int,          userID)
      .input('FirstName',       sql.NVarChar(100), u.FirstName)
      .input('LastName',        sql.NVarChar(100), u.LastName)
      .input('Email',           sql.NVarChar(255), u.Email)
      .input('UserType',        sql.NVarChar(20),  u.UserType)
      .input('AreaID',          sql.NVarChar(50),  u.AreaID)
      .input('IsActive',        sql.Bit,           0)
      .input('IsEmailVerified', sql.Bit,           u.IsEmailVerified)
      .execute('sp_Users_Update');

    await pool.request()
      .input('UserID',    sql.Int,          req.user.userID)
      .input('Action',    sql.NVarChar(100), 'ADMIN_DEACTIVATE')
      .input('Detail',    sql.NVarChar(sql.MAX), `ระงับการใช้งาน UserID: ${userID}`)
      .input('IPAddress', sql.NVarChar(45),  req.ip)
      .execute('sp_AuditLogs_Create');

    res.json({ message: 'ระงับการใช้งานสำเร็จ' });
  } catch (err) {
    console.error('[admin/deactivate]', err);
    res.status(500).json({ message: 'เกิดข้อผิดพลาดภายในเซิร์ฟเวอร์' });
  }
});

// ── PATCH /api/admin/users/:id/profile ───────────────────────
app.patch('/api/admin/users/:id/profile', authMiddleware, adminMiddleware, async (req, res) => {
  const userID = parseInt(req.params.id);
  const { userType, areaID } = req.body;
  if (!VALID_USER_TYPES.includes(userType))
    return res.status(400).json({ message: 'UserType ไม่ถูกต้อง' });
  try {
    const pool = await getPool();
    const cur  = await pool.request().input('UserID', sql.Int, userID).execute('sp_Users_GetByID');
    if (!cur.recordset[0]) return res.status(404).json({ message: 'ไม่พบผู้ใช้' });
    const u = cur.recordset[0];

    await pool.request()
      .input('UserID',          sql.Int,          userID)
      .input('FirstName',       sql.NVarChar(100), u.FirstName)
      .input('LastName',        sql.NVarChar(100), u.LastName)
      .input('Email',           sql.NVarChar(255), u.Email)
      .input('UserType',        sql.NVarChar(20),  userType)
      .input('AreaID',          sql.NVarChar(50),  areaID || null)
      .input('IsActive',        sql.Bit,           u.IsActive)
      .input('IsEmailVerified', sql.Bit,           u.IsEmailVerified)
      .execute('sp_Users_Update');

    await pool.request()
      .input('UserID',    sql.Int,          req.user.userID)
      .input('Action',    sql.NVarChar(100), 'ADMIN_UPDATE_PROFILE')
      .input('Detail',    sql.NVarChar(sql.MAX), `อัปเดต UserID:${userID} → Type:${userType} AreaID:${areaID || '-'}`)
      .input('IPAddress', sql.NVarChar(45),  req.ip)
      .execute('sp_AuditLogs_Create');

    res.json({ message: 'อัปเดตข้อมูลสำเร็จ' });
  } catch (err) {
    console.error('[admin/profile]', err);
    res.status(500).json({ message: 'เกิดข้อผิดพลาดภายในเซิร์ฟเวอร์' });
  }
});

// ── PATCH /api/admin/users/:id/reset-password ────────────────
app.patch('/api/admin/users/:id/reset-password', authMiddleware, adminMiddleware, async (req, res) => {
  const userID = parseInt(req.params.id);
  try {
    const salt = await bcrypt.genSalt(10);
    const hash = await bcrypt.hash('1234', salt);

    const pool = await getPool();
    await pool.request()
      .input('UserID',       sql.Int,          userID)
      .input('PasswordHash', sql.NVarChar(256), hash)
      .input('PasswordSalt', sql.NVarChar(128), salt)
      .execute('sp_Users_UpdatePassword');

    await pool.request()
      .input('UserID',    sql.Int,          req.user.userID)
      .input('Action',    sql.NVarChar(100), 'ADMIN_RESET_PASSWORD')
      .input('Detail',    sql.NVarChar(sql.MAX), `Reset password UserID: ${userID} → 1234`)
      .input('IPAddress', sql.NVarChar(45),  req.ip)
      .execute('sp_AuditLogs_Create');

    res.json({ message: 'Reset password เป็น 1234 สำเร็จ' });
  } catch (err) {
    console.error('[admin/reset-password]', err);
    res.status(500).json({ message: 'เกิดข้อผิดพลาดภายในเซิร์ฟเวอร์' });
  }
});

// ── GET /api/preorder/initial-data ───────────────────────────
app.get('/api/preorder/initial-data', authMiddleware, async (req, res) => {
  try {
    const pool = await getPool();
    const { userType, areaID } = req.user;
    const isBroadUser = ['Super-user', 'Administrator', 'Manager'].includes(userType);

    const prodRes = await pool.request().query(`
      SELECT ProductID as id, ProductCode as code, ProductName as name,
             Price as price, Stock as stock, COALESCE(Weight_pack,0) as weight_pack
      FROM Products WHERE IsActive = 1 ORDER BY ProductName
    `);

    const promoRes = await pool.request().query(`
      SELECT CustomerName, ProductCode as productCode, ProductName,
             PromotionName as promoName
      FROM Promotions
      WHERE IsActive = 1 AND CAST(GETDATE() AS DATE) BETWEEN StartDate AND EndDate
    `);

    const custReq = pool.request();
    let custSQL = `
      SELECT CustomerID as id, CustomerCode as code, CustomerName as name,
             BranchName as branch, CreditLimit, CreditBalance, AreaID as areaId
      FROM Customers
    `;
    if (!isBroadUser && areaID) {
      custSQL += ` WHERE AreaID = @areaID`;
      custReq.input('areaID', sql.NVarChar(50), areaID);
    }
    custSQL += ` ORDER BY CustomerName, BranchName`;
    const custRes = await custReq.query(custSQL);

    const spRes = await pool.request().query(`
      SELECT CustomerCode as customerId, CustomerName,
             ProductCode as productId, ProductName, SpecialPrice as price
      FROM SalePrices
    `);

    const sbRes = await pool.request().query(`
      SELECT BranchName as branchName, ProductName as productName, Stock as stock
      FROM StockBalances
    `);

    let areaName = '';
    if (areaID) {
      const areaRes = await pool.request()
        .input('aID', sql.NVarChar(50), areaID)
        .query(`SELECT AreaName FROM SalesAreas WHERE AreaID = @aID`);
      if (areaRes.recordset[0]) areaName = areaRes.recordset[0].AreaName;
    }

    res.json({
      products:      prodRes.recordset,
      promos:        promoRes.recordset,
      customers:     custRes.recordset,
      salePrices:    spRes.recordset,
      stockBalances: sbRes.recordset,
      areaName,
    });
  } catch (err) {
    console.error('[preorder/initial-data]', err);
    res.status(500).json({ message: 'เกิดข้อผิดพลาดภายในเซิร์ฟเวอร์' });
  }
});

// ── GET /api/preorder/past-orders ────────────────────────────
app.get('/api/preorder/past-orders', authMiddleware, async (req, res) => {
  const { customerName, branchName = '' } = req.query;
  if (!customerName) return res.json([]);
  try {
    const pool   = await getPool();
    const result = await pool.request()
      .input('cName', sql.NVarChar(200), customerName)
      .input('bName', sql.NVarChar(200), branchName)
      .query(`
        SELECT s1.ProductName as name, s1.Quantity as lastQty
        FROM SaleOrders s1
        WHERE s1.CustomerName = @cName
          AND (@bName = '' OR s1.BranchName = @bName)
          AND s1.SaleOrderID = (
            SELECT MAX(s2.SaleOrderID)
            FROM SaleOrders s2
            WHERE s2.CustomerName = @cName
              AND (@bName = '' OR s2.BranchName = @bName)
              AND s2.ProductName = s1.ProductName
          )
        ORDER BY s1.ProductName
      `);
    res.json(result.recordset);
  } catch (err) {
    console.error('[preorder/past-orders]', err);
    res.status(500).json({ message: 'เกิดข้อผิดพลาดภายในเซิร์ฟเวอร์' });
  }
});

// ── GET /api/preorder/delivery-locations ─────────────────────
app.get('/api/preorder/delivery-locations', authMiddleware, async (req, res) => {
  const { customerName } = req.query;
  if (!customerName) return res.json([]);
  try {
    const pool   = await getPool();
    const result = await pool.request()
      .input('cName', sql.NVarChar(200), customerName)
      .query(`SELECT DISTINCT Location FROM DeliveryLocations WHERE CustomerName = @cName ORDER BY Location`);
    res.json(result.recordset.map(r => r.Location));
  } catch (err) {
    console.error('[preorder/delivery-locations]', err);
    res.status(500).json({ message: 'เกิดข้อผิดพลาดภายในเซิร์ฟเวอร์' });
  }
});

// ── POST /api/preorder/order ──────────────────────────────────
app.post('/api/preorder/order', authMiddleware, async (req, res) => {
  const { customerName, branchName, deliveryDate, deliveryLocation, items } = req.body;
  const { userID, areaID } = req.user;
  if (!customerName || !items || items.length === 0)
    return res.status(400).json({ message: 'ข้อมูลไม่ครบถ้วน' });

  try {
    const pool      = await getPool();
    const _now = new Date();
    const orderCode = 'SO-'
      + String(_now.getFullYear()).slice(2)
      + String(_now.getMonth() + 1).padStart(2, '0')
      + String(_now.getDate()).padStart(2, '0')
      + '-'
      + String(_now.getHours()).padStart(2, '0')
      + String(_now.getMinutes()).padStart(2, '0')
      + String(_now.getSeconds()).padStart(2, '0')
      + String(_now.getMilliseconds()).padStart(3, '0');
    const orderDate = new Date();

    let areaName = '';
    if (areaID) {
      const ar = await pool.request()
        .input('aID', sql.NVarChar(50), areaID)
        .query(`SELECT AreaName FROM SalesAreas WHERE AreaID = @aID`);
      if (ar.recordset[0]) areaName = ar.recordset[0].AreaName;
    }

    let totalCost = 0;
    for (const item of items) {
      const qty    = parseInt(item.quantity)    || 1;
      const price  = parseFloat(item.price)     || 0;
      const wpk    = parseFloat(item.weight_pack) || 0;
      totalCost   += price * qty;

      await pool.request()
        .input('OrderCode',        sql.NVarChar(50),    orderCode)
        .input('OrderDate',        sql.DateTime2,       orderDate)
        .input('CustomerName',     sql.NVarChar(200),   customerName)
        .input('BranchName',       sql.NVarChar(200),   branchName || '-')
        .input('OrderType',        sql.NVarChar(100),   item.type || 'สินค้าทั้งหมด')
        .input('ProductName',      sql.NVarChar(200),   item.name)
        .input('Promotion',        sql.NVarChar(200),   item.promotion || null)
        .input('Quantity',         sql.Int,             qty)
        .input('UnitPrice',        sql.Decimal(18, 2),  price)
        .input('TotalAmount',      sql.Decimal(18, 2),  price * qty)
        .input('Weight_pack',      sql.Decimal(10, 3),  wpk)
        .input('TotalKgs',         sql.Decimal(12, 3),  wpk * qty)
        .input('DeliveryDate',     sql.Date,            deliveryDate ? new Date(deliveryDate) : null)
        .input('Status',           sql.NVarChar(50),    'รอจัดส่ง')
        .input('AreaID',           sql.NVarChar(50),    areaID || null)
        .input('AreaName',         sql.NVarChar(200),   areaName || null)
        .input('DeliveryLocation', sql.NVarChar(500),   deliveryLocation || null)
        .input('CreatedByUserID',  sql.Int,             userID)
        .query(`
          INSERT INTO SaleOrders
            (OrderCode,OrderDate,CustomerName,BranchName,OrderType,ProductName,
             Promotion,Quantity,UnitPrice,TotalAmount,Weight_pack,TotalKgs,DeliveryDate,Status,AreaID,AreaName,DeliveryLocation,CreatedByUserID,CreatedAt)
          VALUES
            (@OrderCode,@OrderDate,@CustomerName,@BranchName,@OrderType,@ProductName,
             @Promotion,@Quantity,@UnitPrice,@TotalAmount,@Weight_pack,@TotalKgs,@DeliveryDate,@Status,@AreaID,@AreaName,@DeliveryLocation,@CreatedByUserID,GETDATE())
        `);
    }

    if (totalCost > 0) {
      await pool.request()
        .input('cost',  sql.Decimal(18, 2), totalCost)
        .input('cName', sql.NVarChar(200),  customerName)
        .input('bName', sql.NVarChar(200),  branchName || '-')
        .query(`
          UPDATE Customers SET CreditBalance = CreditBalance - @cost
          WHERE CustomerName = @cName AND BranchName = @bName
        `);
    }

    const dloc = (deliveryLocation || '').trim();
    if (dloc && dloc !== '-') {
      await pool.request()
        .input('cName', sql.NVarChar(200), customerName)
        .input('loc',   sql.NVarChar(500), dloc)
        .query(`
          IF NOT EXISTS (SELECT 1 FROM DeliveryLocations WHERE CustomerName=@cName AND Location=@loc)
            INSERT INTO DeliveryLocations (CustomerName,Location,CreatedAt) VALUES (@cName,@loc,GETDATE())
        `);
    }

    await pool.request()
      .input('UserID',    sql.Int,              userID)
      .input('Action',    sql.NVarChar(100),    'PREORDER_CREATE')
      .input('Detail',    sql.NVarChar(sql.MAX), `${orderCode} - ${customerName} - ${items.length} รายการ - รวม ${totalCost} บาท`)
      .input('IPAddress', sql.NVarChar(45),     req.ip)
      .execute('sp_AuditLogs_Create');

    res.json({ success: true, orderId: orderCode });
  } catch (err) {
    console.error('[preorder/order]', err);
    res.status(500).json({ success: false, message: err.message || 'เกิดข้อผิดพลาดภายในเซิร์ฟเวอร์' });
  }
});

// ── POST /api/admin/import/initial ───────────────────────────
// Accepts multipart Excel (.xlsx) exported from Google Sheets.
// Supported sheets: Customer-Branch, Products, Users, SalePrice, StockBalance
app.post('/api/admin/import/initial', authMiddleware, adminMiddleware, upload.single('file'), async (req, res) => {
  if (!req.file) return res.status(400).json({ success: false, message: 'กรุณาแนบไฟล์ Excel' });

  // Flexible column lookup: normalise key by stripping spaces/underscores/hyphens
  function col(row, ...names) {
    for (const k of Object.keys(row)) {
      const kn = k.toString().trim().toLowerCase().replace(/[\s_\-]+/g, '');
      for (const n of names) {
        if (kn === n.toLowerCase().replace(/[\s_\-]+/g, '')) return (row[k] ?? '').toString().trim();
      }
    }
    return '';
  }

  try {
    const wb   = XLSX.read(req.file.buffer, { type: 'buffer' });
    const pool = await getPool();
    const cnt  = { areas: 0, products: 0, customers: 0, salePrices: 0, stockBalances: 0 };

    function getRows(name) {
      const ws = wb.Sheets[name];
      return ws ? XLSX.utils.sheet_to_json(ws, { defval: '' }) : [];
    }

    // case-insensitive fuzzy sheet finder
    function findSheet(...candidates) {
      for (const c of candidates) {
        const n = c.toLowerCase().replace(/[\s_\-]+/g, '');
        const found = wb.SheetNames.find(s => s.trim().toLowerCase().replace(/[\s_\-]+/g, '') === n);
        if (found) return found;
      }
      return null;
    }

    // ── SalesAreas (Users sheet) ──────────────────────────────
    const usersSheet = findSheet('Users', 'User', 'SalesArea', 'Areas');
    if (usersSheet) {
      for (const row of getRows(usersSheet)) {
        const id = col(row, 'Area_id', 'AreaID', 'Area ID', 'areaId');
        if (!id) continue;
        await pool.request()
          .input('aID', sql.NVarChar(50),  id)
          .input('aNm', sql.NVarChar(200), col(row, 'Area_name', 'AreaName', 'Area Name'))
          .query(`
            MERGE SalesAreas AS t USING (VALUES(@aID,@aNm)) AS s(AreaID,AreaName) ON t.AreaID=s.AreaID
            WHEN MATCHED     THEN UPDATE SET AreaName=s.AreaName
            WHEN NOT MATCHED THEN INSERT (AreaID,AreaName,CreatedAt) VALUES(s.AreaID,s.AreaName,GETDATE());
          `);
        cnt.areas++;
      }
    }

    // ── Products ──────────────────────────────────────────────
    const productsSheet = findSheet('Products', 'Product');
    if (productsSheet) {
      for (const row of getRows(productsSheet)) {
        const nm = col(row, 'Product Name', 'ProductName', 'Name');
        if (!nm) continue;
        const code = col(row, 'Product ID', 'ProductID', 'ProductCode', 'Product Code', 'ID') || nm.substring(0, 50);
        await pool.request()
          .input('code',  sql.NVarChar(50),    code.substring(0, 50))
          .input('nm',    sql.NVarChar(200),   nm)
          .input('price', sql.Decimal(18, 2),  parseFloat(col(row, 'Price', 'price')) || 0)
          .input('stock', sql.Int,             parseInt(col(row, 'Stock', 'stock'))   || 0)
          .input('wpk',   sql.Decimal(10, 3),  parseFloat(col(row, 'Weight_pack', 'WeightPack', 'Weight pack', 'Weight')) || 0)
          .query(`
            MERGE Products AS t
            USING (VALUES(@code,@nm,@price,@stock,@wpk)) AS s(ProductCode,ProductName,Price,Stock,Weight_pack)
            ON t.ProductCode=s.ProductCode
            WHEN MATCHED     THEN UPDATE SET ProductName=s.ProductName,Price=s.Price,Stock=s.Stock,Weight_pack=s.Weight_pack,IsActive=1,UpdatedAt=GETDATE()
            WHEN NOT MATCHED THEN INSERT (ProductCode,ProductName,Price,Stock,Weight_pack,IsActive,CreatedAt,UpdatedAt)
                                  VALUES (s.ProductCode,s.ProductName,s.Price,s.Stock,s.Weight_pack,1,GETDATE(),GETDATE());
          `);
        cnt.products++;
      }
    }

    // ── Customers (Customer-Branch sheet) ─────────────────────
    const custSheet = findSheet('Customer-Branch', 'CustomerBranch', 'Customers', 'Customer');
    if (custSheet) {
      for (const row of getRows(custSheet)) {
        const nm = col(row, 'Customer Name', 'CustomerName', 'Name');
        if (!nm) continue;
        const code = col(row, 'Customer ID', 'CustomerID', 'CustomerCode', 'Cust ID') || nm.substring(0, 50);
        await pool.request()
          .input('code', sql.NVarChar(50),   code.substring(0, 50))
          .input('nm',   sql.NVarChar(200),  nm)
          .input('br',   sql.NVarChar(200),  col(row, 'Branch Name', 'BranchName', 'Branch'))
          .input('lim',  sql.Decimal(18, 2), parseFloat(col(row, 'Credit Limit', 'CreditLimit'))    || 0)
          .input('bal',  sql.Decimal(18, 2), parseFloat(col(row, 'Credit Balance', 'CreditBalance')) || 0)
          .input('aid',  sql.NVarChar(50),   col(row, 'Area_id', 'AreaID', 'Area ID', 'areaId') || null)
          .query(`
            MERGE Customers AS t
            USING (VALUES(@code,@nm,@br,@lim,@bal,@aid)) AS s(CustomerCode,CustomerName,BranchName,CreditLimit,CreditBalance,AreaID)
            ON t.CustomerCode=s.CustomerCode AND t.BranchName=s.BranchName
            WHEN MATCHED     THEN UPDATE SET CustomerName=s.CustomerName,CreditLimit=s.CreditLimit,CreditBalance=s.CreditBalance,AreaID=s.AreaID,UpdatedAt=GETDATE()
            WHEN NOT MATCHED THEN INSERT (CustomerCode,CustomerName,BranchName,CreditLimit,CreditBalance,AreaID,CreatedAt,UpdatedAt)
                                  VALUES (s.CustomerCode,s.CustomerName,s.BranchName,s.CreditLimit,s.CreditBalance,s.AreaID,GETDATE(),GETDATE());
          `);
        cnt.customers++;
      }
    }

    // ── SalePrices ────────────────────────────────────────────
    const spSheet = findSheet('SalePrice', 'SalePrices', 'Sale Price', 'SpecialPrice');
    if (spSheet) {
      for (const row of getRows(spSheet)) {
        const pr = parseFloat(col(row, 'Special Price', 'SpecialPrice', 'Price', 'price'));
        if (!(pr > 0)) continue;
        await pool.request()
          .input('cc', sql.NVarChar(50),   col(row, 'Customer ID', 'CustomerID', 'CustomerCode', 'Cust ID'))
          .input('cn', sql.NVarChar(200),  col(row, 'Customer Name', 'CustomerName'))
          .input('pc', sql.NVarChar(50),   col(row, 'Product ID', 'ProductID', 'ProductCode'))
          .input('pn', sql.NVarChar(200),  col(row, 'Product Name', 'ProductName'))
          .input('pr', sql.Decimal(18, 2), pr)
          .query(`
            MERGE SalePrices AS t
            USING (VALUES(@cc,@cn,@pc,@pn,@pr)) AS s(CustomerCode,CustomerName,ProductCode,ProductName,SpecialPrice)
            ON t.CustomerCode=s.CustomerCode AND t.ProductCode=s.ProductCode
            WHEN MATCHED     THEN UPDATE SET CustomerName=s.CustomerName,ProductName=s.ProductName,SpecialPrice=s.SpecialPrice,UpdatedAt=GETDATE()
            WHEN NOT MATCHED THEN INSERT (CustomerCode,CustomerName,ProductCode,ProductName,SpecialPrice,CreatedAt,UpdatedAt)
                                  VALUES (s.CustomerCode,s.CustomerName,s.ProductCode,s.ProductName,s.SpecialPrice,GETDATE(),GETDATE());
          `);
        cnt.salePrices++;
      }
    }

    // ── StockBalances ─────────────────────────────────────────
    const sbSheet = findSheet('StockBalance', 'StockBalances', 'Stock Balance', 'Stock');
    if (sbSheet) {
      for (const row of getRows(sbSheet)) {
        const pn = col(row, 'Product Name', 'ProductName', 'Product', 'Name');
        if (!pn) continue;
        await pool.request()
          .input('br',  sql.NVarChar(200), col(row, 'Branch Name', 'BranchName', 'Branch'))
          .input('pn',  sql.NVarChar(200), pn)
          .input('stk', sql.Int,           parseInt(col(row, 'Stock', 'stock', 'Quantity', 'Qty')) || 0)
          .query(`
            MERGE StockBalances AS t
            USING (VALUES(@br,@pn,@stk)) AS s(BranchName,ProductName,Stock)
            ON t.BranchName=s.BranchName AND t.ProductName=s.ProductName
            WHEN MATCHED     THEN UPDATE SET Stock=s.Stock,UpdatedAt=GETDATE()
            WHEN NOT MATCHED THEN INSERT (BranchName,ProductName,Stock,UpdatedAt) VALUES(s.BranchName,s.ProductName,s.Stock,GETDATE());
          `);
        cnt.stockBalances++;
      }
    }

    await pool.request()
      .input('UserID',    sql.Int,               req.user.userID)
      .input('Action',    sql.NVarChar(100),     'ADMIN_IMPORT_EXCEL')
      .input('Detail',    sql.NVarChar(sql.MAX), JSON.stringify({ ...cnt, filename: req.file.originalname }))
      .input('IPAddress', sql.NVarChar(45),      req.ip)
      .execute('sp_AuditLogs_Create');

    res.json({ success: true, imported: cnt });
  } catch (err) {
    console.error('[admin/import/excel]', err);
    res.status(500).json({ success: false, message: err.message });
  }
});

// ── GET /api/dashboard ───────────────────────────────────────
app.get('/api/dashboard', authMiddleware, async (req, res) => {
  try {
    const pool = await getPool();
    const { userType, areaID } = req.user;
    const isBroad = ['Super-user', 'Administrator', 'Manager'].includes(userType);

    const now = new Date();
    const firstOfMonth = new Date(now.getFullYear(), now.getMonth(), 1).toISOString().split('T')[0];
    const today        = now.toISOString().split('T')[0];

    const startDate = req.query.startDate || firstOfMonth;
    const endDate   = req.query.endDate   || today;

    // helper: build a request with optional area filter
    const makeReq = (extraInputs = {}) => {
      const r = pool.request()
        .input('sd', sql.Date, new Date(startDate))
        .input('ed', sql.Date, new Date(endDate));
      if (!isBroad && areaID) r.input('aid', sql.NVarChar(50), areaID);
      Object.entries(extraInputs).forEach(([k, v]) => r.input(k, v[0], v[1]));
      return r;
    };
    const areaClause = (!isBroad && areaID) ? 'AND so.AreaID = @aid' : '';
    const priceExpr  = 'COALESCE(so.UnitPrice, p.Price, 0)';

    // 1. period totals
    const periodRes = await makeReq().query(`
      SELECT ISNULL(SUM(${priceExpr} * so.Quantity),0)                              AS Amount,
             ISNULL(SUM(so.Quantity),0)                                              AS Quantity,
             ISNULL(SUM(COALESCE(so.TotalKgs, so.Weight_pack * so.Quantity, 0)),0)  AS TotalKgs
      FROM SaleOrders so LEFT JOIN Products p ON p.ProductName = so.ProductName
      WHERE CAST(so.OrderDate AS DATE) BETWEEN @sd AND @ed ${areaClause}
    `);

    // 2. month-to-date (always current month)
    const mtdReq = pool.request();
    if (!isBroad && areaID) mtdReq.input('aid', sql.NVarChar(50), areaID);
    const mtdRes = await mtdReq.query(`
      SELECT ISNULL(SUM(${priceExpr} * so.Quantity),0)                              AS Amount,
             ISNULL(SUM(so.Quantity),0)                                              AS Quantity,
             ISNULL(SUM(COALESCE(so.TotalKgs, so.Weight_pack * so.Quantity, 0)),0)  AS TotalKgs
      FROM SaleOrders so LEFT JOIN Products p ON p.ProductName = so.ProductName
      WHERE YEAR(so.OrderDate)=YEAR(GETDATE()) AND MONTH(so.OrderDate)=MONTH(GETDATE())
        ${areaClause}
    `);

    // 3. same period previous year
    const prevReq = pool.request()
      .input('sdPrev', sql.Date, new Date(new Date(startDate).setFullYear(new Date(startDate).getFullYear() - 1)))
      .input('edPrev', sql.Date, new Date(new Date(endDate).setFullYear(new Date(endDate).getFullYear() - 1)));
    if (!isBroad && areaID) prevReq.input('aid', sql.NVarChar(50), areaID);
    const prevRes = await prevReq.query(`
      SELECT ISNULL(SUM(${priceExpr} * so.Quantity),0) AS Amount
      FROM SaleOrders so LEFT JOIN Products p ON p.ProductName = so.ProductName
      WHERE CAST(so.OrderDate AS DATE) BETWEEN @sdPrev AND @edPrev ${areaClause}
    `);

    // 4. monthly target
    const sdDate   = new Date(startDate);
    const tgtReq   = pool.request()
      .input('tYear',  sql.Int, sdDate.getFullYear())
      .input('tMonth', sql.Int, sdDate.getMonth() + 1);
    if (!isBroad && areaID) tgtReq.input('aid', sql.NVarChar(50), areaID);
    const tgtRes = await tgtReq.query(`
      SELECT ISNULL(SUM(TargetAmount),0) AS TargetAmount
      FROM MonthlyTargets
      WHERE Year=@tYear AND Month=@tMonth
        AND (${(!isBroad && areaID) ? 'AreaID=@aid OR AreaID IS NULL' : '1=1'})
    `);

    // 5. customer totals in period (sorted by amount desc)
    const rcRes = await makeReq().query(`
      SELECT TOP 50 so.CustomerName, so.BranchName,
             ISNULL(SUM(${priceExpr}*so.Quantity),0)                             AS TotalAmount,
             ISNULL(SUM(so.Quantity),0)                                           AS TotalQuantity,
             ISNULL(SUM(COALESCE(so.TotalKgs,so.Weight_pack*so.Quantity,0)),0)    AS TotalKgs,
             COUNT(DISTINCT so.OrderCode)                                          AS OrderCount
      FROM SaleOrders so LEFT JOIN Products p ON p.ProductName=so.ProductName
      WHERE CAST(so.OrderDate AS DATE) BETWEEN @sd AND @ed ${areaClause}
      GROUP BY so.CustomerName, so.BranchName
      ORDER BY TotalAmount DESC
    `);

    // 7. recent orders last 10 days — grouped by order
    const ordReq = pool.request();
    if (!isBroad && areaID) ordReq.input('aid', sql.NVarChar(50), areaID);
    const ordRes = await ordReq.query(`
      SELECT TOP 200
             so.OrderCode, MAX(so.OrderDate) AS OrderDate,
             so.CustomerName, so.BranchName,
             SUM(COALESCE(so.UnitPrice, p.Price, 0) * so.Quantity)        AS TotalAmount,
             SUM(COALESCE(so.TotalKgs, so.Weight_pack * so.Quantity, 0))   AS TotalKgs,
             MAX(so.Status)   AS Status,
             MAX(so.AreaName) AS AreaName
      FROM SaleOrders so LEFT JOIN Products p ON p.ProductName = so.ProductName
      WHERE CAST(so.OrderDate AS DATE) >= CAST(DATEADD(DAY,-10,GETDATE()) AS DATE)
        ${areaClause}
      GROUP BY so.OrderCode, so.CustomerName, so.BranchName
      ORDER BY MAX(so.OrderDate) DESC
    `);

    const periodAmt = periodRes.recordset[0].Amount;
    const prevAmt   = prevRes.recordset[0].Amount;
    const tgtAmt    = tgtRes.recordset[0].TargetAmount;

    res.json({
      period:          { amount: periodAmt, quantity: periodRes.recordset[0].Quantity, totalKgs: periodRes.recordset[0].TotalKgs },
      mtd:             { amount: mtdRes.recordset[0].Amount, quantity: mtdRes.recordset[0].Quantity, totalKgs: mtdRes.recordset[0].TotalKgs },
      yoy:             { currentAmount: periodAmt, prevYearAmount: prevAmt,
                         pct: prevAmt > 0 ? Math.round((periodAmt - prevAmt) / prevAmt * 100) : null },
      vsTarget:        { targetAmount: tgtAmt, currentAmount: periodAmt,
                         pct: tgtAmt > 0 ? Math.round(periodAmt / tgtAmt * 100) : null },
      customerTotals:  rcRes.recordset,
      recentOrders:    ordRes.recordset,
      startDate, endDate,
    });
  } catch (err) {
    console.error('[dashboard]', err);
    res.status(500).json({ message: 'เกิดข้อผิดพลาดภายในเซิร์ฟเวอร์' });
  }
});

// ── serve index.html ──────────────────────────────────────────
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

app.listen(PORT, () => {
  console.log(`HFC Auth Server running → http://localhost:${PORT}`);
});
