// api/server.js
import express from "express";
import cors from "cors";
import "dotenv/config.js";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import cookieParser from "cookie-parser";
import { pool } from "./db.js";
import { z } from "zod"; // validación

const app = express();
app.use(
  cors({
    origin: process.env.CORS_ORIGIN || "http://localhost:5173",
    credentials: true,
  })
);
app.use(express.json());
app.use(cookieParser());

/* ============ JWT helpers ============ */
const signAccess = (p) =>
  jwt.sign(p, process.env.JWT_SECRET, {
    expiresIn: process.env.JWT_EXPIRES || "2h",
  });
const signRefresh = (p) =>
  jwt.sign(p, process.env.JWT_SECRET, {
    expiresIn: process.env.JWT_REFRESH_EXPIRES || "7d",
  });

/* ============ middlewares base ============ */
function auth(req, res, next) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : null;
  if (!token) return res.status(401).json({ ok: false, message: "No token" });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res
      .status(401)
      .json({ ok: false, message: "Token inválido o vencido" });
  }
}

// asegurar usuario ACTIVO
async function activeUserOnly(req, res, next) {
  try {
    const id = req.user?.idUsuario;
    if (!id)
      return res.status(401).json({ ok: false, message: "Sesión inválida" });
    const [rows] = await pool.query(
      "SELECT estado FROM Usuario WHERE idUsuario=? LIMIT 1",
      [id]
    );
    const estado = rows?.[0]?.estado;
    if (estado !== "activo") {
      return res.status(403).json({ ok: false, message: "Usuario inactivo" });
    }
    next();
  } catch (e) {
    return res.status(500).json({ ok: false, message: e.message });
  }
}

// roles (por si hiciera falta en algún punto)
function hasRole(req, roles = []) {
  const userRoles = req.user?.roles || [];
  return userRoles.some((r) => roles.includes(r));
}

/* ============ Ventanas helper ============ */
const HIDDEN_VENTANAS = new Set([
  "/dashboard",
  "/home",
  "/",
  "/login",
  "/inicio",
]);

async function getAllActiveVentanas() {
  const [vent] = await pool.query(
    "SELECT idVentana, nombreVentana, ubicacion FROM Ventana WHERE estado='activa' ORDER BY nombreVentana"
  );
  return Array.isArray(vent) ? vent : [];
}
function filterVisibleVentanas(vents = []) {
  return (vents || []).filter(
    (v) => v?.ubicacion && !HIDDEN_VENTANAS.has(v.ubicacion)
  );
}

/* ============ Bitácora ============ */
function getIp(req) {
  const xf = (req.headers["x-forwarded-for"] || "").split(",")[0].trim();
  return xf || req.ip || req.connection?.remoteAddress || null;
}

async function logEvent(
  req,
  {
    idUsuario = null,
    tipoEvento = "info",
    descripcionEvento = "",
    moduloAfectado = "",
    idRegistroAfectado = null,
  }
) {
  try {
    const ip = getIp(req);
    const ua = req.headers["user-agent"] || "";
    await pool.execute(
      `INSERT INTO BitacoraEventos
       (idUsuario, fechaHora, tipoEvento, descripcionEvento, ipOrigen, userAgent, moduloAfectado, idRegistroAfectado)
       VALUES (?, NOW(), ?, ?, ?, ?, ?, ?)`,
      [
        idUsuario,
        tipoEvento,
        descripcionEvento,
        ip,
        ua,
        moduloAfectado,
        idRegistroAfectado,
      ]
    );
  } catch (e) {
    console.error("❌ Error registrando en bitácora:", e.code || e.message);
  }
}

/* ============ Health ============ */
app.get("/", async (_req, res) => {
  try {
    const [r] = await pool.query("SELECT 1 AS ok");
    res.json({ ok: true, db: r[0].ok });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});
app.get("/health", async (_req, res) => {
  try {
    const [r] = await pool.query("SELECT 1 AS ok");
    res.json({ ok: true, db: r[0].ok });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

/* =========================================================
   GUARD por Ventana (LECTURA / ESCRITURA)
   ========================================================= */
// Consulta DB para saber si el usuario tiene permiso requerido en una ventana
async function userHasVentanaPermFromDB(
  idUsuario,
  ubicacion,
  required = "lectura"
) {
  // Toma el permiso más fuerte si hay varias filas
  const [rows] = await pool.query(
    `SELECT rv.permisos
       FROM UsuarioRol ur
       INNER JOIN RolVentana rv ON rv.idRol = ur.idRol
       INNER JOIN Ventana v ON v.idVentana = rv.idVentana AND v.estado='activa'
      WHERE ur.idUsuario = ? AND v.ubicacion = ?
      ORDER BY FIELD(LOWER(rv.permisos),'completo','escritura','lectura') ASC
      LIMIT 1`,
    [idUsuario, ubicacion]
  );
  const permisos = (rows?.[0]?.permisos || "").toLowerCase().trim();
  if (!permisos) return false;
  if (permisos === "completo") return true;
  if (required === "lectura") return true; // hay fila → al menos lectura
  return permisos.includes("escritura");
}

function ventanaGuard(ubicacion, required = "lectura") {
  return [
    auth,
    activeUserOnly,
    async (req, res, next) => {
      try {
        // Admin pasa siempre
        if (hasRole(req, ["Administrador"])) return next();

        // Lectura rápida: JWT ya trae ventanas (solo para lectura)
        const userVents = new Set(req.user?.ventanas || []);
        if (required === "lectura" && userVents.has(ubicacion)) {
          return next();
        }

        // Escritura (o lectura estricta si no venía en JWT): validar en DB
        const ok = await userHasVentanaPermFromDB(
          req.user.idUsuario,
          ubicacion,
          required
        );
        if (!ok) {
          return res
            .status(403)
            .json({ ok: false, message: "Acceso denegado (ventana)" });
        }
        next();
      } catch (e) {
        res.status(500).json({ ok: false, message: e.message });
      }
    },
  ];
}

/* =========================================================
   AUTH
   ========================================================= */
app.post("/auth/login", async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    await logEvent(req, {
      tipoEvento: "error",
      descripcionEvento: "Login sin email o password",
      moduloAfectado: "Login",
    });
    return res
      .status(400)
      .json({ ok: false, message: "Digite su correo y contraseña." });
  }

  const [rows] = await pool.execute(
    `SELECT 
        u.idUsuario,
        u.nombreUsuario,
        u.correo,
        u.contrasena,
        u.estado,
        COALESCE(GROUP_CONCAT(DISTINCT r.nombreRol ORDER BY r.nombreRol), '') AS roles,
        COALESCE(GROUP_CONCAT(DISTINCT v.ubicacion ORDER BY v.ubicacion), '') AS ventanas
     FROM Usuario u
     LEFT JOIN UsuarioRol ur ON ur.idUsuario = u.idUsuario
     LEFT JOIN Rol r ON r.idRol = ur.idRol
     LEFT JOIN RolVentana rv ON rv.idRol = r.idRol
     LEFT JOIN Ventana v ON v.idVentana = rv.idVentana AND v.estado='activa'
     WHERE u.correo = ? OR u.nombreUsuario = ?
     GROUP BY u.idUsuario`,
    [email, email]
  );

  if (!rows.length)
    return res
      .status(400)
      .json({ ok: false, message: "Usuario o contraseña inválidos." });

  const u = rows[0];

  if (u.estado !== "activo") {
    await logEvent(req, {
      idUsuario: u.idUsuario,
      tipoEvento: "acceso",
      descripcionEvento: `Intento de login con usuario INACTIVO (${email})`,
      moduloAfectado: "Login",
    });
    return res.status(403).json({ ok: false, message: "Usuario inactivo" });
  }

  const stored = String(u.contrasena || "");
  if (!stored.startsWith("$2")) {
    await logEvent(req, {
      tipoEvento: "error",
      descripcionEvento: `Login fallido: hash inválido (${email})`,
      moduloAfectado: "Login",
    });
    return res
      .status(400)
      .json({ ok: false, message: "Usuario o contraseña inválidos." });
  }

  const okPass = await bcrypt.compare(String(password), stored);
  if (!okPass) {
    await logEvent(req, {
      idUsuario: u.idUsuario,
      tipoEvento: "error",
      descripcionEvento: "Login fallido: contraseña incorrecta",
      moduloAfectado: "Login",
    });
    return res
      .status(400)
      .json({ ok: false, message: "Usuario o contraseña inválidos." });
  }

  let roles = (u.roles ? String(u.roles).split(",") : []).filter(Boolean);
  if (!roles.length) {
    await logEvent(req, {
      idUsuario: u.idUsuario,
      tipoEvento: "error",
      descripcionEvento: "Login fallido: usuario sin roles",
      moduloAfectado: "Login",
    });
    return res
      .status(403)
      .json({ ok: false, message: "Usuario sin rol asignado." });
  }

  let ventanas;
  if (roles.includes("Administrador")) {
    const all = await getAllActiveVentanas();
    ventanas = filterVisibleVentanas(all)
      .map((v) => v.ubicacion)
      .filter(Boolean);
  } else {
    const raw = (u.ventanas ? String(u.ventanas).split(",") : []).filter(
      Boolean
    );
    ventanas = raw.filter((r) => !HIDDEN_VENTANAS.has(r));
  }

  const payload = {
    idUsuario: u.idUsuario,
    correo: u.correo,
    roles,
    ventanas, // para lectura rápida
  };
  const accessToken = signAccess(payload);
  const refreshToken = signRefresh(payload);

  res.cookie("rt", refreshToken, {
    httpOnly: true,
    sameSite: "lax",
    secure: false,
    maxAge: 7 * 24 * 60 * 60 * 1000,
    path: "/",
  });

  await logEvent(req, {
    idUsuario: u.idUsuario,
    tipoEvento: "login",
    descripcionEvento: "Inicio de sesión",
    moduloAfectado: "Login",
  });

  return res.json({
    ok: true,
    accessToken,
    user: {
      idUsuario: u.idUsuario,
      nombreUsuario: u.nombreUsuario,
      correo: u.correo,
      roles,
      ventanas,
    },
  });
});

/* ---------- REFRESH con recálculo real de roles/ventanas ---------- */
app.post("/auth/refresh", async (req, res) => {
  const token = req.cookies?.rt;
  if (!token) return res.status(401).json({ ok: false, message: "No refresh" });

  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    const idUsuario = payload?.idUsuario;
    if (!idUsuario)
      return res.status(401).json({ ok: false, message: "Refresh inválido" });

    // Releer roles y ventanas actuales desde BD (mismo criterio que en login)
    const [rows] = await pool.execute(
      `SELECT 
          u.idUsuario,
          u.nombreUsuario,
          u.correo,
          u.estado,
          COALESCE(GROUP_CONCAT(DISTINCT r.nombreRol ORDER BY r.nombreRol), '') AS roles,
          COALESCE(GROUP_CONCAT(DISTINCT v.ubicacion ORDER BY v.ubicacion), '') AS ventanas
       FROM Usuario u
       LEFT JOIN UsuarioRol ur ON ur.idUsuario = u.idUsuario
       LEFT JOIN Rol r ON r.idRol = ur.idRol
       LEFT JOIN RolVentana rv ON rv.idRol = r.idRol
       LEFT JOIN Ventana v ON v.idVentana = rv.idVentana AND v.estado='activa'
       WHERE u.idUsuario = ?
       GROUP BY u.idUsuario`,
      [idUsuario]
    );

    if (!rows.length)
      return res.status(401).json({ ok: false, message: "Usuario no válido" });

    const u = rows[0];

    if (u.estado !== "activo") {
      return res.status(403).json({ ok: false, message: "Usuario inactivo" });
    }

    let roles = (u.roles ? String(u.roles).split(",") : []).filter(Boolean);
    if (!roles.length) {
      return res
        .status(403)
        .json({ ok: false, message: "Usuario sin rol asignado." });
    }

    let ventanas;
    if (roles.includes("Administrador")) {
      const all = await getAllActiveVentanas();
      ventanas = filterVisibleVentanas(all)
        .map((v) => v.ubicacion)
        .filter(Boolean);
    } else {
      const raw = (u.ventanas ? String(u.ventanas).split(",") : []).filter(
        Boolean
      );
      ventanas = raw.filter((r) => !HIDDEN_VENTANAS.has(r));
    }

    const newAccess = signAccess({
      idUsuario: u.idUsuario,
      correo: u.correo,
      roles,
      ventanas,
    });

    // Rotar refresh para que también lleve los cambios
    const newRefresh = signRefresh({
      idUsuario: u.idUsuario,
      correo: u.correo,
      roles,
      ventanas,
    });
    res.cookie("rt", newRefresh, {
      httpOnly: true,
      sameSite: "lax",
      secure: false,
      maxAge: 7 * 24 * 60 * 60 * 1000,
      path: "/",
    });

    return res.json({ ok: true, accessToken: newAccess });
  } catch {
    return res.status(401).json({ ok: false, message: "Refresh inválido" });
  }
});

app.post("/auth/logout", async (req, res) => {
  res.clearCookie("rt", { path: "/" });
  try {
    if (req.headers.authorization?.startsWith("Bearer ")) {
      const tk = req.headers.authorization.slice(7);
      const u = jwt.verify(tk, process.env.JWT_SECRET);
      await logEvent(req, {
        idUsuario: u.idUsuario,
        tipoEvento: "logout",
        descripcionEvento: "Cierre de sesión",
        moduloAfectado: "Login",
      });
    }
  } catch {}
  return res.json({ ok: true });
});

/* =========================================================
   ENDPOINTS DE PERMISOS / VENTANAS
   ========================================================= */
app.get("/ventanas", ...ventanaGuard("/roles", "lectura"), async (_req, res) => {
  try {
    const vents = await getAllActiveVentanas();
    const visibles = filterVisibleVentanas(vents);
    res.json({ ok: true, data: visibles });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// Devuelve mapa de permisos por ventana para el usuario autenticado
app.get("/mis-permisos", auth, async (req, res) => {
  const { idUsuario, roles } = req.user;
  try {
    if (Array.isArray(roles) && roles.includes("Administrador")) {
      const vents = await getAllActiveVentanas();
      const visibles = filterVisibleVentanas(vents);
      const data = visibles.map((v) => ({
        ubicacion: v.ubicacion,
        permisos: "completo",
      }));
      return res.json({ ok: true, data });
    }

    const [rows] = await pool.execute(
      `SELECT v.ubicacion, rv.permisos
         FROM Usuario u
    LEFT JOIN UsuarioRol ur ON ur.idUsuario = u.idUsuario
    LEFT JOIN RolVentana rv ON rv.idRol = ur.idRol
    LEFT JOIN Ventana v ON v.idVentana = rv.idVentana
        WHERE u.idUsuario = ? AND v.estado='activa'
        GROUP BY v.ubicacion, rv.permisos
        ORDER BY v.ubicacion`,
      [idUsuario]
    );

    const data = (rows || [])
      .filter((r) => r.ubicacion && !HIDDEN_VENTANAS.has(r.ubicacion))
      .map((r) => ({
        ubicacion: r.ubicacion,
        permisos: r.permisos || "lectura",
      }));

    return res.json({ ok: true, data });
  } catch (e) {
    return res.status(500).json({ ok: false, error: e.message });
  }
});

/* =========================================================
   BITÁCORA (para 404 y consultas)
   ========================================================= */
function buildBitacoraWhere({
  q,
  tipoEvento,
  moduloAfectado,
  idUsuario,
  from,
  to,
}) {
  const cond = [];
  const params = [];

  if (q) {
    cond.push(
      `(descripcionEvento LIKE ? OR userAgent LIKE ? OR ipOrigen LIKE ?)`
    );
    params.push(`%${q}%`, `%${q}%`, `%${q}%`);
  }
  if (tipoEvento) {
    cond.push(`tipoEvento = ?`);
    params.push(tipoEvento);
  }
  if (moduloAfectado) {
    cond.push(`moduloAfectado = ?`);
    params.push(moduloAfectado);
  }
  if (idUsuario) {
    cond.push(`idUsuario = ?`);
    params.push(idUsuario);
  }
  if (from) {
    cond.push(`fechaHora >= ?`);
    params.push(from);
  }
  if (to) {
    cond.push(`fechaHora <= ?`);
    params.push(to);
  }

  const whereSql = cond.length ? `WHERE ${cond.join(" AND ")}` : "";
  return { whereSql, params };
}

app.get(
  "/api/bitacora",
  ...ventanaGuard("/bitacora", "lectura"),
  async (req, res) => {
    try {
      const {
        q = "",
        tipoEvento = "",
        moduloAfectado = "",
        idUsuario = "",
        from = "",
        to = "",
        page = "1",
        pageSize = "10",
      } = req.query;

      const p = Math.max(1, parseInt(page, 10) || 1);
      const ps = Math.min(100, Math.max(1, parseInt(pageSize, 10) || 10));
      const offset = (p - 1) * ps;

      const { whereSql, params } = buildBitacoraWhere({
        q,
        tipoEvento,
        moduloAfectado,
        idUsuario,
        from,
        to,
      });

      const [[{ total }]] = await pool.query(
        `SELECT COUNT(*) AS total FROM BitacoraEventos ${whereSql}`,
        params
      );

      const [rows] = await pool.query(
        `SELECT idBitacora, idUsuario, fechaHora, tipoEvento, descripcionEvento, ipOrigen, userAgent, moduloAfectado, idRegistroAfectado
         FROM BitacoraEventos
         ${whereSql}
         ORDER BY fechaHora DESC, idBitacora DESC
         LIMIT ? OFFSET ?`,
        [...params, ps, offset]
      );

      res.json({ ok: true, data: rows, total });
    } catch (e) {
      res.status(500).json({ ok: false, message: e.message });
    }
  }
);

app.get(
  "/api/bitacora/:id",
  ...ventanaGuard("/bitacora", "lectura"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const [rows] = await pool.query(
        `SELECT idBitacora, idUsuario, fechaHora, tipoEvento, descripcionEvento, ipOrigen, userAgent, moduloAfectado, idRegistroAfectado
         FROM BitacoraEventos
        WHERE idBitacora = ?`,
      [id]
    );
    if (!rows.length)
      return res.status(404).json({ ok: false, message: "No encontrado" });
    res.json({ ok: true, data: rows[0] });
  } catch (e) {
    res.status(500).json({ ok: false, message: e.message });
  }
});

/* =========================================================
   USUARIOS (por ventana)
   ========================================================= */
app.get(
  "/usuarios",
  ...ventanaGuard("/usuarios", "lectura"),
  async (_req, res) => {
    try {
      const [rows] = await pool.query(
        `SELECT u.idUsuario, u.nombreUsuario, u.correo, u.estado,
              COALESCE(GROUP_CONCAT(r.nombreRol ORDER BY r.nombreRol), '') AS roles
         FROM Usuario u
    LEFT JOIN UsuarioRol ur ON ur.idUsuario=u.idUsuario
    LEFT JOIN Rol r ON r.idRol=ur.idRol
        GROUP BY u.idUsuario
        ORDER BY u.fechaRegistro DESC`
      );
      const usuarios = Array.isArray(rows)
        ? rows.map((u) => ({
            ...u,
            roles: u.roles ? u.roles.split(",") : [],
          }))
        : [];
      res.json({ ok: true, data: usuarios });
    } catch (e) {
      res.status(500).json({ ok: false, error: e.message });
    }
  }
);

app.post(
  "/usuarios",
  ...ventanaGuard("/usuarios", "escritura"),
  async (req, res) => {
    const { nombreUsuario, correo, contrasena, estado = "activo", idRol } =
      req.body || {};
    if (!nombreUsuario || !correo || !contrasena)
      return res.status(400).json({ ok: false, message: "Faltan datos" });

    const hash = await bcrypt.hash(
      String(contrasena),
      Number(process.env.BCRYPT_ROUNDS || 10)
    );
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      const [r] = await conn.execute(
        `INSERT INTO Usuario
        (nombreUsuario, correo, contrasena, estado, fechaRegistro)
       VALUES (?,?,?,?,NOW())`,
        [nombreUsuario, correo, hash, estado]
      );
      const idUsuario = r.insertId;

      if (idRol) {
        await conn.execute(
          `INSERT INTO UsuarioRol (idUsuario,idRol,fechaAsignacion) VALUES (?,?,NOW())`,
          [idUsuario, idRol]
        );
      }

      await conn.commit();
      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "creacion",
        descripcionEvento: `Creó usuario ${nombreUsuario} (${correo})`,
        moduloAfectado: "Usuarios",
        idRegistroAfectado: idUsuario,
      });
      res.status(201).json({ ok: true, idUsuario });
    } catch (e) {
      await conn.rollback();
      res.status(500).json({ ok: false, error: e.message });
    } finally {
      conn.release();
    }
  }
);

app.put(
  "/usuarios/:idUsuario",
  ...ventanaGuard("/usuarios", "escritura"),
  async (req, res) => {
    const { idUsuario } = req.params;
    const { nombreUsuario, correo, contrasena, estado } = req.body || {};
    const sets = [];
    const vals = [];

    if (nombreUsuario) {
      sets.push("nombreUsuario=?");
      vals.push(nombreUsuario);
    }
    if (correo) {
      sets.push("correo=?");
      vals.push(correo);
    }
    if (typeof estado !== "undefined") {
      sets.push("estado=?");
      vals.push(estado);
    }
    if (contrasena) {
      const hash = await bcrypt.hash(
        String(contrasena),
        Number(process.env.BCRYPT_ROUNDS || 10)
      );
      sets.push("contrasena=?");
      vals.push(hash);
    }
    if (sets.length === 0)
      return res
        .status(400)
        .json({ ok: false, message: "Nada para actualizar" });

    vals.push(idUsuario);
    await pool.execute(
      `UPDATE Usuario SET ${sets.join(", ")} WHERE idUsuario=?`,
      vals
    );

    await logEvent(req, {
      idUsuario: req.user?.idUsuario || null,
      tipoEvento: "actualizacion",
      descripcionEvento: `Actualizó usuario #${idUsuario}`,
      moduloAfectado: "Usuarios",
      idRegistroAfectado: Number(idUsuario),
    });

    res.json({ ok: true });
  }
);

app.delete(
  "/usuarios/:idUsuario",
  ...ventanaGuard("/usuarios", "escritura"),
  async (req, res) => {
    const { idUsuario } = req.params;
    await pool.execute("DELETE FROM Usuario WHERE idUsuario=?", [idUsuario]);
    await logEvent(req, {
      idUsuario: req.user?.idUsuario || null,
      tipoEvento: "eliminacion",
      descripcionEvento: `Eliminó usuario #${idUsuario}`,
      moduloAfectado: "Usuarios",
      idRegistroAfectado: Number(idUsuario),
    });
    res.json({ ok: true });
  }
);

app.patch(
  "/usuarios/:idUsuario/estado",
  ...ventanaGuard("/usuarios", "escritura"),
  async (req, res) => {
    const { idUsuario } = req.params;
    const { estado } = req.body || {};
    if (!["activo", "inactivo"].includes(String(estado))) {
      return res.status(400).json({
        ok: false,
        message: "estado debe ser 'activo' o 'inactivo'",
      });
    }
    const [r] = await pool.execute(
      "UPDATE Usuario SET estado=? WHERE idUsuario=?",
      [estado, idUsuario]
    );
    if (r.affectedRows === 0)
      return res
        .status(404)
        .json({ ok: false, message: "Usuario no encontrado" });

    await logEvent(req, {
      idUsuario: req.user?.idUsuario || null,
      tipoEvento: estado === "activo" ? "modificacion" : "eliminacion",
      descripcionEvento: `${
        estado === "activo" ? "Activó" : "Desactivó"
      } usuario #${idUsuario}`,
      moduloAfectado: "Usuarios",
      idRegistroAfectado: Number(idUsuario),
    });

    res.json({ ok: true, message: `Usuario ${estado} correctamente` });
  }
);

/* relación USUARIO ←→ ROL */
app.get(
  "/usuarios/:idUsuario/roles",
  ...ventanaGuard("/usuarios", "lectura"),
  async (req, res) => {
    const { idUsuario } = req.params;
    const [rows] = await pool.execute(
      `SELECT r.idRol, r.nombreRol
       FROM UsuarioRol ur
       INNER JOIN Rol r ON r.idRol = ur.idRol
      WHERE ur.idUsuario = ?
      ORDER BY r.nombreRol`,
      [idUsuario]
    );
    res.json({ ok: true, data: rows || [] });
  }
);

app.post(
  "/usuarios/:idUsuario/roles",
  ...ventanaGuard("/usuarios", "escritura"),
  async (req, res) => {
    const { idUsuario } = req.params;
    const { idRol } = req.body || {};
    if (!idRol)
      return res.status(400).json({ ok: false, message: "idRol requerido" });
    await pool.execute(
      "INSERT INTO UsuarioRol (idUsuario,idRol,fechaAsignacion) VALUES (?,?,NOW())",
      [idUsuario, idRol]
    );
    res.json({ ok: true });
  }
);

app.delete(
  "/usuarios/:idUsuario/roles/:idRol",
  ...ventanaGuard("/usuarios", "escritura"),
  async (req, res) => {
    const { idUsuario, idRol } = req.params;

    const [[{ c }]] = await pool.query(
      "SELECT COUNT(*) AS c FROM UsuarioRol WHERE idUsuario=?",
      [idUsuario]
    );
    if (Number(c) <= 1) {
      return res.status(400).json({
        ok: false,
        message: "El usuario debe tener al menos un rol.",
      });
    }

    await pool.execute(
      "DELETE FROM UsuarioRol WHERE idUsuario=? AND idRol=?",
      [idUsuario, idRol]
    );
    res.json({ ok: true });
  }
);

/* =========================================================
   ROLES (por ventana)
   ========================================================= */
const RESERVED_ROLE_NAMES = new Set(["administrador", "usuario", "supervisor"]);

app.get("/roles", ...ventanaGuard("/roles", "lectura"), async (_req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT
          r.idRol,
          r.nombreRol,
          r.descripcion,
          r.estado,
          r.fechaCreacion
       FROM Rol r
       ORDER BY r.nombreRol`
    );
    const data = rows.map((r) => ({
      ...r,
      emojiRol: null,
      colorRol: null,
    }));
    res.json({ ok: true, data });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

app.post("/roles", ...ventanaGuard("/roles", "escritura"), async (req, res) => {
  const { nombreRol, descripcion = "", estado = "activo" } = req.body || {};
  if (!nombreRol)
    return res.status(400).json({ ok: false, message: "Falta nombreRol" });

  // Crear roles con nombre reservado solo si es Administrador
  if (
    RESERVED_ROLE_NAMES.has(String(nombreRol).toLowerCase()) &&
    !hasRole(req, ["Administrador"])
  ) {
    return res.status(403).json({
      ok: false,
      message: "Solo Administrador puede crear roles base",
    });
  }

  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [r] = await conn.execute(
      `INSERT INTO Rol (nombreRol, descripcion, estado, fechaCreacion)
       VALUES (?,?,?,NOW())`,
      [nombreRol, descripcion, estado]
    );
    await conn.commit();
    res.status(201).json({ ok: true, idRol: r.insertId });
  } catch (e) {
    await conn.rollback();
    if (e.code === "ER_DUP_ENTRY")
      return res
        .status(409)
        .json({ ok: false, message: "El rol ya existe" });
    res.status(500).json({ ok: false, error: e.message });
  } finally {
    conn.release();
  }
});

app.put(
  "/roles/:idRol",
  ...ventanaGuard("/roles", "escritura"),
  async (req, res) => {
    const { idRol } = req.params;
    const { nombreRol, descripcion, estado } = req.body || {};
    const sets = [];
    const vals = [];

    // averigua el nombre actual del rol
    const [[curr]] = await pool.query(
      "SELECT nombreRol FROM Rol WHERE idRol=? LIMIT 1",
      [idRol]
    );
    if (!curr)
      return res.status(404).json({ ok: false, message: "Rol no encontrado" });

    const currentName = String(curr.nombreRol || "");
    const isBase = RESERVED_ROLE_NAMES.has(currentName.toLowerCase());

    // si es base y me mandan nombre distinto → bloquear (renombre no permitido)
    if (
      isBase &&
      typeof nombreRol !== "undefined" &&
      String(nombreRol).toLowerCase() !== currentName.toLowerCase()
    ) {
      return res.status(400).json({
        ok: false,
        message: "No puedes renombrar roles base del sistema",
      });
    }

    // solo permitir setear nombre si NO es base
    if (typeof nombreRol !== "undefined" && !isBase) {
      if (!String(nombreRol).trim()) {
        return res.status(400).json({
          ok: false,
          message: "nombreRol no puede estar vacío",
        });
      }
      // impedir usar nombres reservados en otros roles
      if (RESERVED_ROLE_NAMES.has(String(nombreRol).toLowerCase())) {
        return res.status(400).json({
          ok: false,
          message: "Nombre reservado de rol base",
        });
      }
      sets.push("nombreRol=?");
      vals.push(nombreRol);
    }

    if (typeof descripcion !== "undefined") {
      sets.push("descripcion=?");
      vals.push(descripcion);
    }
    if (typeof estado !== "undefined") {
      sets.push("estado=?");
      vals.push(estado);
    }

    if (!sets.length) {
      return res.status(400).json({ ok: false, message: "Nada para actualizar" });
    }

    vals.push(idRol);
    await pool.execute(`UPDATE Rol SET ${sets.join(", ")} WHERE idRol=?`, vals);
    res.json({ ok: true });
  }
);

app.delete(
  "/roles/:idRol",
  ...ventanaGuard("/roles", "escritura"),
  async (req, res) => {
    const { idRol } = req.params;

    const [base] = await pool.execute(
      "SELECT nombreRol FROM Rol WHERE idRol=?",
      [idRol]
    );
    const nombre = (base[0]?.nombreRol || "").toLowerCase();
    if (RESERVED_ROLE_NAMES.has(nombre)) {
      return res.status(400).json({
        ok: false,
        message: "Rol base del sistema: no se puede eliminar",
      });
    }

    const [[count]] = await pool.query(
      "SELECT COUNT(*) AS c FROM UsuarioRol WHERE idRol=?",
      [idRol]
    );
    if (count.c > 0)
      return res.status(409).json({
        ok: false,
        message: "No se puede eliminar: el rol está asignado a usuarios",
      });

    await pool.execute("DELETE FROM RolVentana WHERE idRol=?", [idRol]);
    await pool.execute("DELETE FROM Rol WHERE idRol=?", [idRol]);
    res.json({ ok: true });
  }
);

app.get(
  "/roles/:idRol/ventanas",
  ...ventanaGuard("/roles", "lectura"),
  async (req, res) => {
    const { idRol } = req.params;
    try {
      const [rows] = await pool.query(
        `SELECT rv.idRolVentana,
              rv.idVentana,
              v.nombreVentana,
              v.ubicacion,
              rv.permisos
         FROM RolVentana rv
         INNER JOIN Ventana v ON v.idVentana = rv.idVentana
        WHERE rv.idRol = ?
        ORDER BY v.nombreVentana`,
        [idRol]
      );
      const data = (rows || []).filter(
        (r) => r.ubicacion && !HIDDEN_VENTANAS.has(r.ubicacion)
      );
      res.json({ ok: true, data });
    } catch (e) {
      res.status(500).json({ ok: false, error: e.message });
    }
  }
);

app.put(
  "/roles/:idRol/ventanas",
  ...ventanaGuard("/roles", "escritura"),
  async (req, res) => {
    const { idRol } = req.params;
    const { ventanas = [] } = req.body || {};

    // Solo Admin puede modificar ventanas de roles base
    const [[curr]] = await pool.query(
      "SELECT nombreRol FROM Rol WHERE idRol=? LIMIT 1",
      [idRol]
    );
    if (!curr)
      return res.status(404).json({ ok: false, message: "Rol no encontrado" });
    const isBase = RESERVED_ROLE_NAMES.has(
      String(curr.nombreRol).toLowerCase()
    );
    if (isBase && !hasRole(req, ["Administrador"])) {
      return res.status(403).json({
        ok: false,
        message: "Solo Administrador puede modificar permisos de roles base",
      });
    }

    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      await conn.execute("DELETE FROM RolVentana WHERE idRol=?", [idRol]);
      for (const v of ventanas) {
        if (!v.idVentana) continue;
        await conn.execute(
          "INSERT INTO RolVentana (idRol, idVentana, permisos, fechaAsignacion) VALUES (?,?,?,NOW())",
          [idRol, v.idVentana, v.permisos || "lectura"]
        );
      }
      await conn.commit();
      res.json({ ok: true });
    } catch (e) {
      await conn.rollback();
      res.status(500).json({ ok: false, error: e.message });
    } finally {
      conn.release();
    }
  }
);

/* =========================================================
   GESTIÓN FINANCIERA (por ventana)
   ========================================================= */
function buildWhereMovs({ mes, tipo, incluyeOcultos, desde, hasta }) {
  const cond = [];
  const params = [];

  if (mes) {
    cond.push(`DATE_FORMAT(fecha, '%Y-%m') = ?`);
    params.push(mes);
  }
  if (tipo === "ingreso" || tipo === "egreso") {
    cond.push(`tipo = ?`);
    params.push(tipo);
  }
  if (desde) {
    cond.push(`fecha >= ?`);
    params.push(desde);
  }
  if (hasta) {
    cond.push(`fecha <= ?`);
    params.push(hasta);
  }
  if (incluyeOcultos !== "1") {
    cond.push(`visible = 1`);
  }

  const whereSql = cond.length ? `WHERE ${cond.join(" AND ")}` : "";
  return { whereSql, params };
}

// ⚠️ En BD la ventana es /gestionFinanciera
app.get(
  "/finanzas/movimientos",
  ...ventanaGuard("/gestionFinanciera", "lectura"),
  async (req, res) => {
    try {
      const {
        mes = "",
        tipo = "",
        incluyeOcultos = "0",
        desde = "",
        hasta = "",
      } = req.query;
      const { whereSql, params } = buildWhereMovs({
        mes,
        tipo,
        incluyeOcultos,
        desde,
        hasta,
      });
      const sql = `
      SELECT id, tipo, categoria, descripcion, fecha, monto, visible
      FROM vista_movimientos_union
      ${whereSql}
      ORDER BY fecha DESC, id DESC`;
      const [rows] = await pool.query(sql, params);
      res.json({ ok: true, data: rows });
    } catch (e) {
      console.error(e);
      res
        .status(500)
        .json({ ok: false, message: "Error listando movimientos" });
    }
  }
);

app.post(
  "/finanzas/movimientos",
  ...ventanaGuard("/gestionFinanciera", "escritura"),
  async (req, res) => {
    try {
      const {
        tipo,
        categoria,
        descripcion,
        fecha,
        monto,
        idDonante = null,
        idProyecto = null,
        metodoPago = null,
      } = req.body || {};
      if (!tipo || !descripcion || !fecha || !(Number(monto) > 0)) {
        return res.status(400).json({
          ok: false,
          message: "Campos: tipo, descripcion, fecha, monto>0",
        });
      }
      if (tipo === "ingreso") {
        const [r] = await pool.execute(
          `INSERT INTO donaciones (fecha,idDonante,idProyecto,monto,metodoPago,descripcion,visible)
         VALUES (?,?,?,?,?,?,1)`,
          [fecha, idDonante, idProyecto, monto, metodoPago, descripcion]
        );
        await logEvent(req, {
          idUsuario: req.user?.idUsuario || null,
          tipoEvento: "creacion",
          descripcionEvento: `Creó ingreso #${r.insertId}`,
          moduloAfectado: "GestionFinanciera",
          idRegistroAfectado: r.insertId,
        });
        return res.status(201).json({
          ok: true,
          data: {
            id: r.insertId,
            tipo,
            categoria: "Donaciones",
            descripcion,
            fecha,
            monto,
            visible: 1,
          },
        });
      }
      if (tipo === "egreso") {
        const cat = categoria || "Otros";
        const [r] = await pool.execute(
          `INSERT INTO gastos (fecha,idProyecto,concepto,monto,responsable,categoria,visible)
         VALUES (?,?,?,?,?,?,1)`,
          [fecha, idProyecto, descripcion, monto, null, cat]
        );
        await logEvent(req, {
          idUsuario: req.user?.idUsuario || null,
          tipoEvento: "creacion",
          descripcionEvento: `Creó egreso #${r.insertId}`,
          moduloAfectado: "GestionFinanciera",
          idRegistroAfectado: r.insertId,
        });
        return res.status(201).json({
          ok: true,
          data: {
            id: r.insertId,
            tipo,
            categoria: cat,
            descripcion,
            fecha,
            monto,
            visible: 1,
          },
        });
      }
      res.status(400).json({ ok: false, message: "tipo inválido" });
    } catch (e) {
      console.error(e);
      res.status(500).json({ ok: false, message: "Error creando movimiento" });
    }
  }
);

app.put(
  "/finanzas/movimientos/:tipo/:id",
  ...ventanaGuard("/gestionFinanciera", "escritura"),
  async (req, res) => {
    try {
      const { tipo, id } = req.params;
      const { categoria, descripcion, fecha, monto } = req.body || {};
      if (!descripcion || !fecha || !(Number(monto) > 0)) {
        return res.status(400).json({
          ok: false,
          message: "Campos: descripcion, fecha, monto>0",
        });
      }
      if (tipo === "ingreso") {
        await pool.execute(
          `UPDATE donaciones SET descripcion=?, fecha=?, monto=? WHERE idDonacion=?`,
          [descripcion, fecha, monto, id]
        );
      } else if (tipo === "egreso") {
        await pool.execute(
          `UPDATE gastos SET concepto=?, fecha=?, monto=?, categoria=? WHERE idGasto=?`,
          [descripcion, fecha, monto, categoria || "Otros", id]
        );
      } else {
        return res.status(400).json({ ok: false, message: "tipo inválido" });
      }
      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "actualizacion",
        descripcionEvento: `Actualizó ${tipo} #${id}`,
        moduloAfectado: "GestionFinanciera",
        idRegistroAfectado: Number(id),
      });
      res.json({ ok: true });
    } catch (e) {
      console.error(e);
      res.status(500).json({ ok: false, message: "Error actualizando" });
    }
  }
);

app.patch(
  "/finanzas/movimientos/:tipo/:id/visible",
  ...ventanaGuard("/gestionFinanciera", "escritura"),
  async (req, res) => {
    try {
      const { tipo, id } = req.params;
      const { visible } = req.body || {};
      if (!(visible === 0 || visible === 1))
        return res
          .status(400)
          .json({ ok: false, message: "visible debe ser 0 o 1" });
      if (tipo === "ingreso") {
        await pool.execute(
          `UPDATE donaciones SET visible=? WHERE idDonacion=?`,
          [visible, id]
        );
      } else if (tipo === "egreso") {
        await pool.execute(
          `UPDATE gastos SET visible=? WHERE idGasto=?`,
          [visible, id]
        );
      } else {
        return res.status(400).json({ ok: false, message: "tipo inválido" });
      }
      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "actualizacion",
        descripcionEvento: `Cambio visibilidad ${tipo} #${id} → ${visible}`,
        moduloAfectado: "GestionFinanciera",
        idRegistroAfectado: Number(id),
      });
      res.json({ ok: true });
    } catch (e) {
      console.error(e);
      res
        .status(500)
        .json({ ok: false, message: "Error cambiando visibilidad" });
    }
  }
);

/* =========================================================
   ANIMALES (por ventana)
   ========================================================= */
const AnimalSchema = z.object({
  nombre: z.string(),
  tipo: z.string(),
  raza: z.string().optional(),
  edad: z.string(),
  peso: z.string(),
  sexo: z.string(),
  tamaño: z.string(),
  fechaRescate: z.string(), // YYYY-MM-DD
  ubicacion: z.string(),
  rescatista: z.string(),
  estadoSalud: z.string(),
  vacunado: z.boolean(),
  esterilizado: z.boolean(),
  adopcion: z.string(),
  refugio: z.string(),
});
const AnimalUpdateSchema = AnimalSchema.partial();

const animales = express.Router();

animales.get(
  "/",
  ...ventanaGuard("/animales", "lectura"),
  async (_req, res) => {
    try {
      const [rows] = await pool.query(
        `SELECT
         id AS id,
         nombre, tipo, raza, edad, peso, sexo,
         tamano AS tamaño,
         DATE_FORMAT(fecha_rescate, '%Y-%m-%d') AS fechaRescate,
         ubicacion, rescatista,
         estado_salud AS estadoSalud,
         vacunado, esterilizado, adopcion, refugio
       FROM animales
       ORDER BY id DESC`
      );
      res.json({ ok: true, data: rows });
    } catch (e) {
      res.status(500).json({ ok: false, error: e.message });
    }
  }
);

animales.post(
  "/",
  ...ventanaGuard("/animales", "escritura"),
  async (req, res) => {
    try {
      const a = AnimalSchema.parse(req.body);
      const [r] = await pool.execute(
        `INSERT INTO animales
       (nombre, tipo, raza, edad, peso, sexo, tamano, fecha_rescate, ubicacion, rescatista, estado_salud, vacunado, esterilizado, adopcion, refugio)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
        [
          a.nombre,
          a.tipo,
          a.raza ?? null,
          a.edad,
          a.peso,
          a.sexo,
          a["tamaño"],
          a.fechaRescate,
          a.ubicacion,
          a.rescatista,
          a.estadoSalud,
          a.vacunado ? 1 : 0,
          a.esterilizado ? 1 : 0,
          a.adopcion,
          a.refugio,
        ]
      );
      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "creacion",
        descripcionEvento: `Creó animal #${r.insertId} (${a.nombre})`,
        moduloAfectado: "Animales",
        idRegistroAfectado: r.insertId,
      });
      res.status(201).json({ ok: true, id: r.insertId });
    } catch (e) {
      const msg = e?.issues ? "Datos inválidos" : String(e?.message || e);
      res.status(400).json({ ok: false, error: msg });
    }
  }
);

animales.put(
  "/:id",
  ...ventanaGuard("/animales", "escritura"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const upd = AnimalUpdateSchema.parse(req.body || {});
      const sets = [];
      const vals = [];

      const map = {
        nombre: "nombre",
        tipo: "tipo",
        raza: "raza",
        edad: "edad",
        peso: "peso",
        sexo: "sexo",
        tamaño: "tamano",
        fechaRescate: "fecha_rescate",
        ubicacion: "ubicacion",
        rescatista: "rescatista",
        estadoSalud: "estado_salud",
        vacunado: "vacunado",
        esterilizado: "esterilizado",
        adopcion: "adopcion",
        refugio: "refugio",
      };

      for (const [kFront, kDb] of Object.entries(map)) {
        if (kFront in upd) {
          let v = upd[kFront];
          if (kFront === "vacunado" || kFront === "esterilizado") v = v ? 1 : 0;
          sets.push(`${kDb}=?`);
          vals.push(v ?? null);
        }
      }

      if (sets.length === 0) {
        return res
          .status(400)
          .json({ ok: false, message: "Nada para actualizar" });
      }

      vals.push(id);
      const [r] = await pool.execute(
        `UPDATE animales SET ${sets.join(", ")} WHERE id=?`,
        vals
      );

      if (r.affectedRows === 0) {
        return res
          .status(404)
          .json({ ok: false, message: "Animal no encontrado" });
      }

      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "actualizacion",
        descripcionEvento: `Actualizó animal #${id}`,
        moduloAfectado: "Animales",
        idRegistroAfectado: Number(id),
      });

      res.json({ ok: true });
    } catch (e) {
      const msg = e?.issues ? "Datos inválidos" : String(e?.message || e);
      res.status(400).json({ ok: false, error: msg });
    }
  }
);

animales.delete(
  "/:id",
  ...ventanaGuard("/animales", "escritura"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const [r] = await pool.execute(`DELETE FROM animales WHERE id=?`, [id]);
      if (r.affectedRows === 0) {
        return res
          .status(404)
          .json({ ok: false, message: "Animal no encontrado" });
      }
      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "eliminacion",
        descripcionEvento: `Eliminó animal #${id}`,
        moduloAfectado: "Animales",
        idRegistroAfectado: Number(id),
      });
      res.json({ ok: true });
    } catch (e) {
      res.status(500).json({ ok: false, error: e.message });
    }
  }
);
app.use("/api/animales", animales);

/* =========================================================
   DESPARASITACIONES (por ventana)
   ========================================================= */
const DespSchema = z.object({
  idAnimal: z.number().int().positive().optional(),
  animal: z.string().optional(),
  tipo: z.string().optional().default(""),
  desparasitante: z.string(),
  dosis: z.string().optional().default(""),
  fechaAplicacion: z.string(),
  proximaDosis: z.string().optional().nullable(),
  veterinario: z.string().optional().default(""),
  estado: z
    .enum(["aplicada", "pendiente", "vencida"])
    .optional()
    .default("pendiente"),
  viaAdministracion: z
    .enum(["Oral", "Inyectable", "Tópica"])
    .optional()
    .default("Oral"),
  observaciones: z.string().optional().default(""),
});
const DespUpdateSchema = DespSchema.partial();

async function resolveAnimalId({ idAnimal, animal }) {
  if (idAnimal && Number(idAnimal) > 0) return Number(idAnimal);
  if (animal && animal.trim()) {
    const [rows] = await pool.query(
      `SELECT id FROM animales WHERE nombre = ? LIMIT 1`,
      [animal.trim()]
    );
    if (rows?.length) return Number(rows[0].id);
  }
  return null;
}

const desps = express.Router();

// ⚠️ En BD la ventana es /htlDesparasitaciones
desps.get(
  "/",
  ...ventanaGuard("/htlDesparasitaciones", "lectura"),
  async (_req, res) => {
    try {
      const [rows] = await pool.query(
        `SELECT
         d.idDesparasitacion AS id,
         d.idAnimal,
         COALESCE(a.nombre,'') AS animal,
         COALESCE(a.tipo, d.tipo) AS tipo,
         d.desparasitante,
         d.dosis,
         DATE_FORMAT(d.fechaAplicacion,'%Y-%m-%d') AS fechaAplicacion,
         DATE_FORMAT(d.proximaDosis,'%Y-%m-%d')   AS proximaDosis,
         d.veterinario,
         d.estado,
         d.viaAdministracion,
         d.observaciones
       FROM Desparasitaciones d
       LEFT JOIN animales a ON a.id = d.idAnimal
       ORDER BY d.idDesparasitacion DESC`
      );
      res.json({ ok: true, data: rows });
    } catch (e) {
      res.status(500).json({ ok: false, error: e.message });
    }
  }
);

desps.post(
  "/",
  ...ventanaGuard("/htlDesparasitaciones", "escritura"),
  async (req, res) => {
    try {
      const d = DespSchema.parse(req.body || {});
      const idAnimal = await resolveAnimalId({
        idAnimal: d.idAnimal,
        animal: d.animal,
      });
      if (!idAnimal) {
        return res.status(400).json({
          ok: false,
          message:
            "Debe enviar idAnimal válido o un nombre de animal existente.",
        });
      }
      const [r] = await pool.execute(
        `INSERT INTO Desparasitaciones
       (idAnimal, tipo, desparasitante, dosis, fechaAplicacion, proximaDosis, veterinario, estado, viaAdministracion, observaciones)
       VALUES (?,?,?,?,?,?,?,?,?,?)`,
        [
          idAnimal,
          d.tipo || "",
          d.desparasitante,
          d.dosis || "",
          d.fechaAplicacion,
          d.proximaDosis || null,
          d.veterinario || "",
          d.estado || "pendiente",
          d.viaAdministracion || "Oral",
          d.observaciones || "",
        ]
      );
      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "creacion",
        descripcionEvento: `Creó desparasitación #${r.insertId} (idAnimal ${idAnimal})`,
        moduloAfectado: "Desparasitaciones",
        idRegistroAfectado: r.insertId,
      });
      res.status(201).json({ ok: true, id: r.insertId });
    } catch (e) {
      const msg = e?.issues ? "Datos inválidos" : String(e?.message || e);
      res.status(400).json({ ok: false, error: msg });
    }
  }
);

desps.put(
  "/:id",
  ...ventanaGuard("/htlDesparasitaciones", "escritura"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const upd = DespUpdateSchema.parse(req.body || {});
      const sets = [];
      const vals = [];

      const map = {
        idAnimal: "idAnimal",
        tipo: "tipo",
        desparasitante: "desparasitante",
        dosis: "dosis",
        fechaAplicacion: "fechaAplicacion",
        proximaDosis: "proximaDosis",
        veterinario: "veterinario",
        estado: "estado",
        viaAdministracion: "viaAdministracion",
        observaciones: "observaciones",
      };

      if (!upd.idAnimal && upd.animal) {
        const idResolved = await resolveAnimalId({ animal: upd.animal });
        if (!idResolved) {
          return res.status(400).json({
            ok: false,
            message: "El nombre de animal no existe en tabla animales",
          });
        }
        upd.idAnimal = idResolved;
      }

      for (const [kFront, kDb] of Object.entries(map)) {
        if (kFront in upd) {
          let v = upd[kFront];
          if (
            kFront === "fechaAplicacion" ||
            kFront === "proximaDosis"
          ) {
            if (!v) v = null;
          }
          sets.push(`${kDb}=?`);
          vals.push(v ?? null);
        }
      }

      if (!sets.length) {
        return res
          .status(400)
          .json({ ok: false, message: "Nada para actualizar" });
      }

      vals.push(id);
      const [r] = await pool.execute(
        `UPDATE Desparasitaciones SET ${sets.join(
          ", "
        )} WHERE idDesparasitacion=?`,
        vals
      );
      if (r.affectedRows === 0) {
        return res
          .status(404)
          .json({ ok: false, message: "Registro no encontrado" });
      }

      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "actualizacion",
        descripcionEvento: `Actualizó desparasitación #${id}`,
        moduloAfectado: "Desparasitaciones",
        idRegistroAfectado: Number(id),
      });

      res.json({ ok: true });
    } catch (e) {
      const msg = e?.issues ? "Datos inválidos" : String(e?.message || e);
      res.status(400).json({ ok: false, error: msg });
    }
  }
);

desps.delete(
  "/:id",
  ...ventanaGuard("/htlDesparasitaciones", "escritura"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const [r] = await pool.execute(
        `DELETE FROM Desparasitaciones WHERE idDesparasitacion=?`,
        [id]
      );
      if (r.affectedRows === 0) {
        return res
          .status(404)
          .json({ ok: false, message: "Registro no encontrado" });
      }
      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "eliminacion",
        descripcionEvento: `Eliminó desparasitación #${id}`,
        moduloAfectado: "Desparasitaciones",
        idRegistroAfectado: Number(id),
      });
      res.json({ ok: true });
    } catch (e) {
      res.status(500).json({ ok: false, error: e.message });
    }
  }
);
app.use("/api/desparasitaciones", desps);

/* =========================================================
   VACUNAS (por ventana)
   ========================================================= */
const VacunaSchema = z.object({
  idAnimal: z.number().int().positive().optional(),
  animal: z.string().optional(),
  tipo: z.string().optional().default(""),
  vacuna: z.string(),
  lote: z.string().optional().default(""),
  fechaAplicacion: z.string(),
  proximaDosis: z.string().optional().nullable(),
  veterinario: z.string().optional().default(""),
  estado: z
    .enum(["aplicada", "pendiente", "vencida"])
    .optional()
    .default("pendiente"),
  observaciones: z.string().optional().default(""),
});
const VacunaUpdateSchema = VacunaSchema.partial();

const vacunas = express.Router();

// ⚠️ En BD la ventana es /htlVacunas
vacunas.get(
  "/",
  ...ventanaGuard("/htlVacunas", "lectura"),
  async (_req, res) => {
    try {
      const [rows] = await pool.query(
        `SELECT
         v.idVacuna AS id,
         v.idAnimal,
         COALESCE(a.nombre,'') AS animal,
         v.tipo,
         v.vacuna,
         v.lote,
         DATE_FORMAT(v.fechaAplicacion,'%Y-%m-%d') AS fechaAplicacion,
         DATE_FORMAT(v.proximaDosis,'%Y-%m-%d')   AS proximaDosis,
         v.veterinario,
         v.estado,
         v.observaciones
       FROM Vacunas v
       LEFT JOIN animales a ON a.id = v.idAnimal
       ORDER BY v.idVacuna DESC`
      );
      res.json({ ok: true, data: rows });
    } catch (e) {
      console.error(e);
      res
        .status(500)
        .json({ ok: false, message: "Error listando vacunas" });
    }
  }
);

vacunas.post(
  "/",
  ...ventanaGuard("/htlVacunas", "escritura"),
  async (req, res) => {
    try {
      const data = VacunaSchema.parse(req.body || {});
      const idAnimal = await resolveAnimalId({
        idAnimal: data.idAnimal,
        animal: data.animal,
      });
      if (!idAnimal) {
        return res.status(400).json({
          ok: false,
          message:
            "Debe enviar idAnimal válido o un nombre de animal existente.",
        });
      }
      const [r] = await pool.execute(
        `INSERT INTO Vacunas
       (idAnimal, tipo, vacuna, lote, fechaAplicacion, proximaDosis, veterinario, estado, observaciones)
       VALUES (?,?,?,?,?,?,?,?,?)`,
        [
          idAnimal,
          data.tipo || "",
          data.vacuna,
          data.lote || "",
          data.fechaAplicacion,
          data.proximaDosis || null,
          data.veterinario || "",
          data.estado || "pendiente",
          data.observaciones || "",
        ]
      );
      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "creacion",
        descripcionEvento: `Creó vacuna #${r.insertId} (idAnimal ${idAnimal})`,
        moduloAfectado: "Vacunas",
        idRegistroAfectado: r.insertId,
      });
      res.status(201).json({ ok: true, id: r.insertId });
    } catch (e) {
      const msg = e?.issues ? "Datos inválidos" : String(e?.message || e);
      res.status(400).json({ ok: false, message: msg });
    }
  }
);

vacunas.put(
  "/:id",
  ...ventanaGuard("/htlVacunas", "escritura"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const upd = VacunaUpdateSchema.parse(req.body || {});
      const sets = [];
      const vals = [];

      if (!upd.idAnimal && upd.animal) {
        const idRes = await resolveAnimalId({ animal: upd.animal });
        if (!idRes) {
          return res.status(400).json({
            ok: false,
            message: "El nombre de animal no existe en tabla animales",
          });
        }
        upd.idAnimal = idRes;
      }

      const map = {
        idAnimal: "idAnimal",
        tipo: "tipo",
        vacuna: "vacuna",
        lote: "lote",
        fechaAplicacion: "fechaAplicacion",
        proximaDosis: "proximaDosis",
        veterinario: "veterinario",
        estado: "estado",
        observaciones: "observaciones",
      };

      for (const [fk, col] of Object.entries(map)) {
        if (fk in upd) {
          let v = upd[fk];
          if (
            (fk === "fechaAplicacion" || fk === "proximaDosis") &&
            !v
          )
            v = null;
          sets.push(`${col}=?`);
          vals.push(v ?? null);
        }
      }

      if (!sets.length) {
        return res
          .status(400)
          .json({ ok: false, message: "Nada para actualizar" });
      }

      vals.push(id);
      const [r] = await pool.execute(
        `UPDATE Vacunas SET ${sets.join(", ")} WHERE idVacuna=?`,
        vals
      );

      if (r.affectedRows === 0) {
        return res
          .status(404)
          .json({ ok: false, message: "Vacuna no encontrada" });
      }

      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "actualizacion",
        descripcionEvento: `Actualizó vacuna #${id}`,
        moduloAfectado: "Vacunas",
        idRegistroAfectado: Number(id),
      });

      res.json({ ok: true });
    } catch (e) {
      const msg = e?.issues ? "Datos inválidos" : String(e?.message || e);
      res.status(400).json({ ok: false, message: msg });
    }
  }
);

vacunas.delete(
  "/:id",
  ...ventanaGuard("/htlVacunas", "escritura"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const [r] = await pool.execute(
        `DELETE FROM Vacunas WHERE idVacuna=?`,
        [id]
      );
      if (r.affectedRows === 0) {
        return res
          .status(404)
          .json({ ok: false, message: "Vacuna no encontrada" });
      }
      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "eliminacion",
        descripcionEvento: `Eliminó vacuna #${id}`,
        moduloAfectado: "Vacunas",
        idRegistroAfectado: Number(id),
      });
      res.json({ ok: true });
    } catch (e) {
      res
        .status(500)
        .json({ ok: false, message: "Error eliminando vacuna" });
    }
  }
);
app.use("/api/vacunas", vacunas);

/* =========================================================
   VISITAS VETERINARIAS (por ventana)
   ========================================================= */
const VisitaSchema = z.object({
  idAnimal: z.number().int().positive().optional(),
  animal: z.string().optional(),
  tipo: z.string().min(1, "Tipo de visita requerido"),
  fecha: z.string().min(1, "Fecha requerida"),
  proxima: z.string().optional().nullable(),
  peso: z.string().optional().default(""),
  temperatura: z.string().optional().default(""),
  veterinario: z.string().optional().default(""),
  clinica: z.string().optional().default(""),
  diagnostico: z.string().optional().default(""),
});
const VisitaUpdateSchema = VisitaSchema.partial();

async function resolveAnimalIdForVisita({ idAnimal, animal }) {
  if (idAnimal && Number(idAnimal) > 0) return Number(idAnimal);
  if (animal && animal.trim()) {
    const [rows] = await pool.query(
      `SELECT id FROM animales WHERE nombre = ? LIMIT 1`,
      [animal.trim()]
    );
    if (rows?.length) return Number(rows[0].id);
  }
  return null;
}

const visitas = express.Router();

// ⚠️ En BD la ventana es /htlVisitas
visitas.get(
  "/",
  ...ventanaGuard("/htlVisitas", "lectura"),
  async (_req, res) => {
    try {
      const [rows] = await pool.query(
        `SELECT
         v.idVisita AS id,
         v.idAnimal,
         COALESCE(a.nombre, '') AS animal,
         v.tipo,
         DATE_FORMAT(v.fecha, '%Y-%m-%d')   AS fecha,
         DATE_FORMAT(v.proxima, '%Y-%m-%d') AS proxima,
         v.peso,
         v.temperatura,
         v.veterinario,
         v.clinica,
         v.diagnostico
       FROM Visitas v
       LEFT JOIN animales a ON a.id = v.idAnimal
       ORDER BY v.idVisita DESC`
      );
      res.json({ ok: true, data: rows });
    } catch (e) {
      console.error(e);
      res.status(500).json({ ok: false, message: "Error listando visitas" });
    }
  }
);

visitas.post(
  "/",
  ...ventanaGuard("/htlVisitas", "escritura"),
  async (req, res) => {
    try {
      const data = VisitaSchema.parse(req.body || {});
      const idAnimal = await resolveAnimalIdForVisita({
        idAnimal: data.idAnimal,
        animal: data.animal,
      });
      if (!idAnimal) {
        return res.status(400).json({
          ok: false,
          message:
            "Debe enviar idAnimal válido o un nombre de animal existente.",
        });
      }

      const [r] = await pool.execute(
        `INSERT INTO Visitas
       (idAnimal, tipo, fecha, proxima, peso, temperatura, veterinario, clinica, diagnostico)
       VALUES (?,?,?,?,?,?,?,?,?)`,
        [
          idAnimal,
          data.tipo,
          data.fecha,
          data.proxima || null,
          data.peso || null,
          data.temperatura || null,
          data.veterinario || null,
          data.clinica || null,
          data.diagnostico || null,
        ]
      );

      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "creacion",
        descripcionEvento: `Creó visita veterinaria #${r.insertId} (idAnimal ${idAnimal})`,
        moduloAfectado: "Visitas",
        idRegistroAfectado: r.insertId,
      });

      res.status(201).json({
        ok: true,
        data: {
          id: r.insertId,
          idAnimal,
          animal: data.animal || "",
          tipo: data.tipo,
          fecha: data.fecha,
          proxima: data.proxima || null,
          peso: data.peso || "",
          temperatura: data.temperatura || "",
          veterinario: data.veterinario || "",
          clinica: data.clinica || "",
          diagnostico: data.diagnostico || "",
        },
      });
    } catch (e) {
      const msg = e?.issues ? "Datos inválidos" : String(e?.message || e);
      res.status(400).json({ ok: false, message: msg });
    }
  }
);

visitas.put(
  "/:id",
  ...ventanaGuard("/htlVisitas", "escritura"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const upd = VisitaUpdateSchema.parse(req.body || {});
      const sets = [];
      const vals = [];

      if (!upd.idAnimal && upd.animal) {
        const idRes = await resolveAnimalIdForVisita({ animal: upd.animal });
        if (!idRes) {
          return res.status(400).json({
            ok: false,
            message: "El nombre de animal no existe en tabla animales",
          });
        }
        upd.idAnimal = idRes;
      }

      const map = {
        idAnimal: "idAnimal",
        tipo: "tipo",
        fecha: "fecha",
        proxima: "proxima",
        peso: "peso",
        temperatura: "temperatura",
        veterinario: "veterinario",
        clinica: "clinica",
        diagnostico: "diagnostico",
      };

      for (const [fk, col] of Object.entries(map)) {
        if (fk in upd) {
          let v = upd[fk];
          if (fk === "proxima" && !v) v = null;
          sets.push(`${col}=?`);
          vals.push(v ?? null);
        }
      }

      if (!sets.length) {
        return res
          .status(400)
          .json({ ok: false, message: "Nada para actualizar" });
      }

      vals.push(id);
      const [r] = await pool.execute(
        `UPDATE Visitas SET ${sets.join(", ")} WHERE idVisita=?`,
        vals
      );

      if (r.affectedRows === 0) {
        return res
          .status(404)
          .json({ ok: false, message: "Visita no encontrada" });
      }

      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "actualizacion",
        descripcionEvento: `Actualizó visita veterinaria #${id}`,
        moduloAfectado: "Visitas",
        idRegistroAfectado: Number(id),
      });

      res.json({ ok: true });
    } catch (e) {
      const msg = e?.issues ? "Datos inválidos" : String(e?.message || e);
      res.status(400).json({ ok: false, message: msg });
    }
  }
);

visitas.delete(
  "/:id",
  ...ventanaGuard("/htlVisitas", "escritura"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const [r] = await pool.execute(
        `DELETE FROM Visitas WHERE idVisita=?`,
        [id]
      );
      if (r.affectedRows === 0) {
        return res
          .status(404)
          .json({ ok: false, message: "Visita no encontrada" });
      }
      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "eliminacion",
        descripcionEvento: `Eliminó visita veterinaria #${id}`,
        moduloAfectado: "Visitas",
        idRegistroAfectado: Number(id),
      });
      res.json({ ok: true });
    } catch (e) {
      res
        .status(500)
        .json({ ok: false, message: "Error eliminando visita" });
    }
  }
);
app.use("/api/visitas", visitas);

/* =========================================================
   ENFERMEDADES (por ventana)
   ========================================================= */
const EnfSchema = z.object({
  idAnimal: z.number().int().positive().optional(),
  animal: z.string().optional(), // alternativamente por nombre
  enfermedad: z.string().min(1, "Enfermedad requerida"),
  diagnostico: z.string().optional().default(""),
  veterinario: z.string().optional().default(""),
  fecha: z.string().min(1, "Fecha requerida"), // YYYY-MM-DD
  tratamiento: z.string().optional().default(""),
  costo: z.string().optional().default(""),
  observaciones: z.string().optional().default(""),
});
const EnfUpdateSchema = EnfSchema.partial();

const enfs = express.Router();

// ⚠️ En BD la ventana es /htlEnfermedades
enfs.get(
  "/",
  ...ventanaGuard("/htlEnfermedades", "lectura"),
  async (_req, res) => {
    try {
      const [rows] = await pool.query(
        `SELECT
         e.idEnfermedad AS id,
         e.idAnimal,
         COALESCE(a.nombre,'') AS animal,
         e.enfermedad,
         e.diagnostico,
         e.veterinario,
         DATE_FORMAT(e.fecha,'%Y-%m-%d') AS fecha,
         e.tratamiento,
         e.costo,
         e.observaciones
       FROM Enfermedades e
       LEFT JOIN animales a ON a.id = e.idAnimal
       ORDER BY e.idEnfermedad DESC`
      );
      res.json({ ok: true, data: rows });
    } catch (e) {
      res
        .status(500)
        .json({ ok: false, message: "Error listando enfermedades" });
    }
  }
);

enfs.post(
  "/",
  ...ventanaGuard("/htlEnfermedades", "escritura"),
  async (req, res) => {
    try {
      const data = EnfSchema.parse(req.body || {});
      // Reusar helper ya definido arriba (en Desparasitaciones)
      const idAnimal = await resolveAnimalId({
        idAnimal: data.idAnimal,
        animal: data.animal,
      });
      if (!idAnimal) {
        return res.status(400).json({
          ok: false,
          message:
            "Debe enviar idAnimal válido o un nombre de animal existente.",
        });
      }

      const [r] = await pool.execute(
        `INSERT INTO Enfermedades
       (idAnimal, enfermedad, diagnostico, veterinario, fecha, tratamiento, costo, observaciones)
       VALUES (?,?,?,?,?,?,?,?)`,
        [
          idAnimal,
          data.enfermedad,
          data.diagnostico || "",
          data.veterinario || "",
          data.fecha,
          data.tratamiento || "",
          data.costo || "",
          data.observaciones || "",
        ]
      );

      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "creacion",
        descripcionEvento: `Creó enfermedad #${r.insertId} (idAnimal ${idAnimal})`,
        moduloAfectado: "Enfermedades",
        idRegistroAfectado: r.insertId,
      });

      res.status(201).json({
        ok: true,
        data: {
          id: r.insertId,
          idAnimal,
          animal: data.animal || "",
          enfermedad: data.enfermedad,
          diagnostico: data.diagnostico || "",
          veterinario: data.veterinario || "",
          fecha: data.fecha,
          tratamiento: data.tratamiento || "",
          costo: data.costo || "",
          observaciones: data.observaciones || "",
        },
      });
    } catch (e) {
      const msg = e?.issues ? "Datos inválidos" : String(e?.message || e);
      res.status(400).json({ ok: false, message: msg });
    }
  }
);

enfs.put(
  "/:id",
  ...ventanaGuard("/htlEnfermedades", "escritura"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const upd = EnfUpdateSchema.parse(req.body || {});
      const sets = [];
      const vals = [];

      // permitir enviar 'animal' (nombre) para resolver idAnimal
      if (!upd.idAnimal && upd.animal) {
        const idRes = await resolveAnimalId({ animal: upd.animal });
        if (!idRes) {
          return res.status(400).json({
            ok: false,
            message: "El nombre de animal no existe en tabla animales",
          });
        }
        upd.idAnimal = idRes;
      }

      const map = {
        idAnimal: "idAnimal",
        enfermedad: "enfermedad",
        diagnostico: "diagnostico",
        veterinario: "veterinario",
        fecha: "fecha",
        tratamiento: "tratamiento",
        costo: "costo",
        observaciones: "observaciones",
      };

      for (const [fk, col] of Object.entries(map)) {
        if (fk in upd) {
          const v = upd[fk];
          sets.push(`${col}=?`);
          vals.push(v ?? null);
        }
      }
      if (!sets.length)
        return res
          .status(400)
          .json({ ok: false, message: "Nada para actualizar" });

      vals.push(id);
      const [r] = await pool.execute(
        `UPDATE Enfermedades SET ${sets.join(", ")} WHERE idEnfermedad=?`,
        vals
      );
      if (r.affectedRows === 0) {
        return res
          .status(404)
          .json({ ok: false, message: "Enfermedad no encontrada" });
      }

      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "actualizacion",
        descripcionEvento: `Actualizó enfermedad #${id}`,
        moduloAfectado: "Enfermedades",
        idRegistroAfectado: Number(id),
      });

      res.json({ ok: true });
    } catch (e) {
      const msg = e?.issues ? "Datos inválidos" : String(e?.message || e);
      res.status(400).json({ ok: false, message: msg });
    }
  }
);

enfs.delete(
  "/:id",
  ...ventanaGuard("/htlEnfermedades", "escritura"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const [r] = await pool.execute(
        `DELETE FROM Enfermedades WHERE idEnfermedad=?`,
        [id]
      );
      if (r.affectedRows === 0) {
        return res
          .status(404)
          .json({ ok: false, message: "Enfermedad no encontrada" });
      }
      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "eliminacion",
        descripcionEvento: `Eliminó enfermedad #${id}`,
        moduloAfectado: "Enfermedades",
        idRegistroAfectado: Number(id),
      });
      res.json({ ok: true });
    } catch (e) {
      res
        .status(500)
        .json({ ok: false, message: "Error eliminando enfermedad" });
    }
  }
);

app.use("/api/enfermedades", enfs);

/* =========================================================
   CONTROL DE ALIMENTACIÓN (por ventana)  [USANDO ControlAlimentacion]
   ========================================================= */
const FeedSchema = z.object({
  idAnimal: z.number().int().positive(),
  tipoAlimento: z.string().min(1),
  cantidadGramos: z.number().nonnegative(),
  frecuencia: z.string().optional().default(""),
  observaciones: z.string().optional().default(""),
  fechaRegistro: z.string().min(1), // YYYY-MM-DD
});
const FeedUpdateSchema = FeedSchema.partial();

const feed = express.Router();

// GET: lista
feed.get(
  "/",
  ...ventanaGuard("/controlAlimentacion", "lectura"),
  async (_req, res) => {
    try {
      const [rows] = await pool.query(
        `SELECT
         c.idControl      AS id,
         c.idAnimal       AS idAnimal,
         COALESCE(a.nombre,'') AS animal,
         c.tipoAlimento   AS tipoAlimento,
         c.cantidadGramos AS cantidadGramos,
         c.frecuencia     AS frecuencia,
         c.observaciones  AS observaciones,
         DATE_FORMAT(c.fechaRegistro,'%Y-%m-%d') AS fechaRegistro
       FROM ControlAlimentacion c
       LEFT JOIN animales a ON a.id = c.idAnimal
       ORDER BY c.fechaRegistro DESC, c.idControl DESC`
      );
      res.json({ ok: true, data: rows });
    } catch (e) {
      console.error(
        "❌ ControlAlimentacion.get error:",
        e.code || e.message,
        e
      );
      res
        .status(500)
        .json({ ok: false, message: "Error listando alimentación" });
    }
  }
);

// POST: crear
feed.post(
  "/",
  ...ventanaGuard("/controlAlimentacion", "escritura"),
  async (req, res) => {
    try {
      const d = FeedSchema.parse({
        ...req.body,
        idAnimal: Number(req.body?.idAnimal || 0),
        cantidadGramos: Number(req.body?.cantidadGramos || 0),
      });

      const [r] = await pool.execute(
        `INSERT INTO ControlAlimentacion
       (idAnimal, tipoAlimento, cantidadGramos, frecuencia, observaciones, fechaRegistro)
       VALUES (?,?,?,?,?,?)`,
        [
          d.idAnimal,
          d.tipoAlimento,
          d.cantidadGramos,
          d.frecuencia || "",
          d.observaciones || "",
          d.fechaRegistro,
        ]
      );

      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "creacion",
        descripcionEvento: `Creó control alimentación #${r.insertId} (animal ${d.idAnimal})`,
        moduloAfectado: "Alimentacion",
        idRegistroAfectado: r.insertId,
      });

      res.status(201).json({
        ok: true,
        data: {
          id: r.insertId,
          idAnimal: d.idAnimal,
          animal: "",
          tipoAlimento: d.tipoAlimento,
          cantidadGramos: d.cantidadGramos,
          frecuencia: d.frecuencia || "",
          observaciones: d.observaciones || "",
          fechaRegistro: d.fechaRegistro,
        },
      });
    } catch (e) {
      const msg = e?.issues ? "Datos inválidos" : String(e?.message || e);
      res.status(400).json({ ok: false, message: msg });
    }
  }
);

// PUT: actualizar
feed.put(
  "/:id",
  ...ventanaGuard("/controlAlimentacion", "escritura"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const upd = FeedUpdateSchema.parse({
        ...req.body,
        idAnimal:
          req.body?.idAnimal === undefined
            ? undefined
            : Number(req.body.idAnimal),
        cantidadGramos:
          req.body?.cantidadGramos === undefined
            ? undefined
            : Number(req.body.cantidadGramos),
      });

      const map = {
        idAnimal: "idAnimal",
        tipoAlimento: "tipoAlimento",
        cantidadGramos: "cantidadGramos",
        frecuencia: "frecuencia",
        observaciones: "observaciones",
        fechaRegistro: "fechaRegistro",
      };
      const sets = [],
        vals = [];
      for (const [k, col] of Object.entries(map)) {
        if (k in upd) {
          sets.push(`${col}=?`);
          vals.push(upd[k] ?? null);
        }
      }
      if (!sets.length)
        return res
          .status(400)
          .json({ ok: false, message: "Nada para actualizar" });

      vals.push(id);
      const [r] = await pool.execute(
        `UPDATE ControlAlimentacion SET ${sets.join(
          ", "
        )} WHERE idControl=?`,
        vals
      );
      if (r.affectedRows === 0)
        return res
          .status(404)
          .json({ ok: false, message: "Registro no encontrado" });

      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "actualizacion",
        descripcionEvento: `Actualizó control alimentación #${id}`,
        moduloAfectado: "Alimentacion",
        idRegistroAfectado: Number(id),
      });

      res.json({ ok: true });
    } catch (e) {
      const msg = e?.issues ? "Datos inválidos" : String(e?.message || e);
      res.status(400).json({ ok: false, message: msg });
    }
  }
);

// DELETE
feed.delete(
  "/:id",
  ...ventanaGuard("/controlAlimentacion", "escritura"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const [r] = await pool.execute(
        `DELETE FROM ControlAlimentacion WHERE idControl=?`,
        [id]
      );
      if (r.affectedRows === 0)
        return res
          .status(404)
          .json({ ok: false, message: "Registro no encontrado" });

      await logEvent(req, {
        idUsuario: req.user?.idUsuario || null,
        tipoEvento: "eliminacion",
        descripcionEvento: `Eliminó control alimentación #${id}`,
        moduloAfectado: "Alimentacion",
        idRegistroAfectado: Number(id),
      });

      res.json({ ok: true });
    } catch (e) {
      res
        .status(500)
        .json({ ok: false, message: "Error eliminando alimentación" });
    }
  }
);

app.use("/api/alimentacion", feed);

/* ===================== montar servidor ===================== */
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`✅ API levantada en puerto ${PORT}`);
});
