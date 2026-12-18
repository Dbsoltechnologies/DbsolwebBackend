
import "dotenv/config";
import express from "express";
import cors from "cors";
import jwt from "jsonwebtoken";
import bcrypt from "bcrypt";
import nodemailer from "nodemailer";
import { sql, poolPromise } from "./db.js";

const app = express();

const PORT = Number(process.env.PORT || 5000);
const JWT_SECRET = process.env.JWT_SECRET;
const TOKEN_TTL = "7d";

if (!JWT_SECRET || JWT_SECRET.length < 32) {
    throw new Error("Set a JWT_SECRET of at least 32 characters in .env");
}

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// --------------------------------------------------
// DATABASE HELPERS
// --------------------------------------------------

const getPool = () => poolPromise;

const hasColumn = async (tableName, columnName) => {
    const pool = await getPool();

    const result = await pool.request()
        .input("tableName", sql.NVarChar(128), tableName)
        .input("columnName", sql.NVarChar(128), columnName)
        .query(`
            SELECT COUNT(*) AS total
            FROM INFORMATION_SCHEMA.COLUMNS
            WHERE TABLE_SCHEMA = 'dbo'
              AND TABLE_NAME = @tableName
              AND COLUMN_NAME = @columnName
        `);

    return result.recordset[0].total > 0;
};

const signToken = (user) => {
    return jwt.sign(user, JWT_SECRET, {
        expiresIn: TOKEN_TTL
    });
};

// --------------------------------------------------
// AUTHENTICATION
// --------------------------------------------------

const authenticate = (req, res, next) => {
    const authHeader = req.headers.authorization || "";

    const token = authHeader.startsWith("Bearer ")
        ? authHeader.substring(7)
        : "";

    if (!token) {
        return res.status(401).json({
            success: false,
            message: "Please sign in first."
        });
    }

    try {
        req.user = jwt.verify(token, JWT_SECRET);
        next();
    } catch {
        return res.status(401).json({
            success: false,
            message: "Invalid or expired session."
        });
    }
};

const requireAdmin = (req, res, next) => {
    if (req.user.role !== "admin") {
        return res.status(403).json({
            success: false,
            message: "Admin access required."
        });
    }

    next();
};

// --------------------------------------------------
// EMPLOYEE LOGIN
// Requires Employee.password_hash (bcrypt hash)
// --------------------------------------------------

app.post("/api/login", async (req, res) => {
    try {
        const { loginId, empId, password } = req.body;

        const identifier = String(loginId || empId || "").trim();

        if (!identifier || !password) {
            return res.status(400).json({
                success: false,
                message: "Employee ID and password are required."
            });
        }

        const pool = await getPool();

        // Employee schema uses emp_id and email.
        const result = await pool.request()
            .input("identifier", sql.VarChar(255), identifier)
            .query(`
                SELECT TOP 1 *
                FROM dbo.Employee
                WHERE emp_id = @identifier
                   OR LOWER(email) = LOWER(@identifier)
            `);

        const employee = result.recordset[0];

        if (!employee) {
            return res.status(401).json({
                success: false,
                message: "Invalid employee ID or password."
            });
        }

        if (!employee.password_hash) {
            return res.status(501).json({
                success: false,
                message: "Employee password_hash is not configured. Add a secure password hash before enabling login."
            });
        }

        const validPassword = await bcrypt.compare(
            password,
            employee.password_hash
        );

        if (!validPassword) {
            return res.status(401).json({
                success: false,
                message: "Invalid employee ID or password."
            });
        }

        const user = {
            id: employee.user_id || null,
            empId: employee.emp_id,
            email: employee.email,
            name: `${employee.first_name} ${employee.last_name}`.trim(),
            role: "employee"
        };

        const token = signToken(user);

        return res.json({
            success: true,
            message: "Employee login successful.",
            token,
            session: {
                access_token: token,
                token_type: "bearer"
            },
            user
        });

    } catch (error) {
        console.error("Employee login error:", error.message);

        return res.status(500).json({
            success: false,
            message: "Unable to login.",
            error: error.message
        });
    }
});

// --------------------------------------------------
// ADMIN LOGIN
// Requires Admin.password_hash (bcrypt hash)
// --------------------------------------------------

app.post("/api/admin/login", async (req, res) => {
    try {
        const { loginId, password } = req.body;

        const identifier = String(loginId || "").trim();

        if (!identifier || !password) {
            return res.status(400).json({
                success: false,
                message: "Admin ID and password are required."
            });
        }

        const pool = await getPool();

        const hasPassword = await hasColumn("Admin", "password_hash");

        if (!hasPassword) {
            return res.status(501).json({
                success: false,
                message: "Admin login is not configured. The Admin table needs a password_hash column."
            });
        }

        const result = await pool.request()
            .input("identifier", sql.VarChar(255), identifier)
            .query(`
                SELECT TOP 1 *
                FROM dbo.Admin
                WHERE admin_id = @identifier
                   OR LOWER(email) = LOWER(@identifier)
            `);

        const admin = result.recordset[0];

        if (!admin || !admin.password_hash) {
            return res.status(401).json({
                success: false,
                message: "Invalid admin ID or password."
            });
        }

        const validPassword = await bcrypt.compare(
            password,
            admin.password_hash
        );

        if (!validPassword) {
            return res.status(401).json({
                success: false,
                message: "Invalid admin ID or password."
            });
        }

        const user = {
            id: String(admin.id),
            adminId: admin.admin_id,
            email: admin.email,
            name: admin.admin_name,
            role: "admin"
        };

        const token = signToken(user);

        return res.json({
            success: true,
            message: "Admin login successful.",
            token,
            user
        });

    } catch (error) {
        console.error("Admin login error:", error.message);

        return res.status(500).json({
            success: false,
            message: "Admin login failed.",
            error: error.message
        });
    }
});

// --------------------------------------------------
// EMPLOYEE PROFILE
// --------------------------------------------------

app.get("/api/profile", authenticate, async (req, res) => {
    try {
        if (req.user.role === "admin") {
            return res.json({
                success: true,
                role: "admin",
                name: req.user.name,
                email: req.user.email
            });
        }

        const pool = await getPool();

        const result = await pool.request()
            .input("empId", sql.VarChar(50), req.user.empId)
            .query(`
                SELECT *
                FROM dbo.Employee
                WHERE emp_id = @empId
            `);

        if (!result.recordset.length) {
            return res.status(404).json({
                success: false,
                message: "Employee profile not found."
            });
        }

        return res.json({
            success: true,
            employee: result.recordset[0]
        });

    } catch (error) {
        console.error("Profile error:", error.message);

        return res.status(500).json({
            success: false,
            message: "Unable to load employee profile."
        });
    }
});

// --------------------------------------------------
// GET ALL EMPLOYEES
// --------------------------------------------------

app.get("/api/employees", authenticate, async (req, res) => {
    try {
        const pool = await getPool();

        if (req.user.role === "admin") {
            const result = await pool.request().query(`
                SELECT *
                FROM dbo.Employee
                ORDER BY emp_id
            `);

            return res.json({
                success: true,
                employees: result.recordset
            });
        }

        const result = await pool.request()
            .input("empId", sql.VarChar(50), req.user.empId)
            .query(`
                SELECT *
                FROM dbo.Employee
                WHERE emp_id = @empId
            `);

        return res.json({
            success: true,
            employees: result.recordset
        });

    } catch (error) {
        console.error("Employees error:", error.message);

        return res.status(500).json({
            success: false,
            message: "Unable to load employees."
        });
    }
});

// --------------------------------------------------
// CREATE EMPLOYEE
// --------------------------------------------------

app.post("/api/employees", authenticate, requireAdmin, async (req, res) => {
    try {
        const {
            emp_id,
            first_name,
            last_name,
            email,
            mobile,
            department,
            designation,
            joining_date,
            employee_type,
            password,
            alternate_mobile,
            gender,
            dob,
            salary,
            leave_balance,
            permanent_address,
            temporary_address,
            marital_status,
            status
        } = req.body;

        if (!emp_id || !first_name || !last_name || !email) {
            return res.status(400).json({
                success: false,
                message: "Employee ID, first name, last name and email are required."
            });
        }

        const trimmedPassword = String(password || "").trim();
        if (trimmedPassword && trimmedPassword.length < 8) {
            return res.status(400).json({
                success: false,
                message: "Password must be at least 8 characters."
            });
        }

        const pool = await getPool();

        const request = pool.request()
            .input("emp_id", sql.VarChar(50), String(emp_id).trim())
            .input("first_name", sql.NVarChar(100), String(first_name).trim())
            .input("last_name", sql.NVarChar(100), String(last_name).trim())
            .input("email", sql.NVarChar(255), String(email).trim().toLowerCase())
            .input("mobile", sql.VarChar(20), mobile || null)
            .input("department", sql.NVarChar(100), department || null)
            .input("designation", sql.NVarChar(100), designation || null);

        const optionalColumns = [
            ["joining_date", joining_date, sql.Date],
            ["employee_type", employee_type, sql.VarChar(50)],
            ["alternate_mobile", alternate_mobile, sql.VarChar(20)],
            ["gender", gender, sql.VarChar(20)],
            ["dob", dob, sql.Date],
            ["salary", salary, sql.Decimal(12, 2)],
            ["leave_balance", leave_balance, sql.Int],
            ["permanent_address", permanent_address, sql.NVarChar(sql.MAX)],
            ["temporary_address", temporary_address, sql.NVarChar(sql.MAX)],
            ["marital_status", marital_status, sql.VarChar(50)],
            ["status", status, sql.VarChar(20)]
        ];

        let extraColumns = "";
        let extraValues = "";

        for (const [column, value, type] of optionalColumns) {
            if (value !== undefined && value !== "" && await hasColumn("Employee", column)) {
                request.input(column, type, value);
                extraColumns += `, [${column}]`;
                extraValues += `, @${column}`;
            }
        }

        if (trimmedPassword && await hasColumn("Employee", "password_hash")) {
            const passwordHash = await bcrypt.hash(trimmedPassword, 10);
            request.input("password_hash", sql.VarChar(255), passwordHash);
            extraColumns += ", [password_hash]";
            extraValues += ", @password_hash";
        }

        await request.query(`
            INSERT INTO dbo.Employee (
                emp_id,
                first_name,
                last_name,
                email,
                mobile,
                department,
                designation
                ${extraColumns}
            )
            VALUES (
                @emp_id,
                @first_name,
                @last_name,
                @email,
                @mobile,
                @department,
                @designation
                ${extraValues}
            )
        `);

        return res.status(201).json({
            success: true,
            message: "Employee created successfully."
        });

    } catch (error) {
        console.error("Create employee error:", error.message);

        return res.status(400).json({
            success: false,
            message: "Unable to create employee.",
            error: error.message
        });
    }
});

// --------------------------------------------------
// UPDATE EMPLOYEE
// --------------------------------------------------

app.patch("/api/employees/:empId", authenticate, requireAdmin, async (req, res) => {
    try {
        const targetEmpId = String(req.params.empId || "").trim();
        const body = req.body || {};

        if (!targetEmpId) {
            return res.status(400).json({
                success: false,
                message: "Employee ID is required."
            });
        }

        // Required fields cannot be blanked out when they are supplied.
        for (const field of ["emp_id", "first_name", "last_name", "email"]) {
            if (body[field] !== undefined && !String(body[field]).trim()) {
                return res.status(400).json({
                    success: false,
                    message: "Employee ID, first name, last name and email are required."
                });
            }
        }

        const trimmedPassword = String(body.password || "").trim();

        if (trimmedPassword && trimmedPassword.length < 8) {
            return res.status(400).json({
                success: false,
                message: "Password must be at least 8 characters."
            });
        }

        const pool = await getPool();

        const existing = await pool.request()
            .input("targetEmpId", sql.VarChar(50), targetEmpId)
            .query(`
                SELECT COUNT(*) AS total
                FROM dbo.Employee
                WHERE emp_id = @targetEmpId
            `);

        if (existing.recordset[0].total === 0) {
            return res.status(404).json({
                success: false,
                message: "Employee not found."
            });
        }

        const request = pool.request()
            .input("targetEmpId", sql.VarChar(50), targetEmpId);

        const assignments = [];

        const fieldMap = [
            ["emp_id", sql.VarChar(50), (v) => String(v).trim()],
            ["first_name", sql.NVarChar(100), (v) => String(v).trim()],
            ["last_name", sql.NVarChar(100), (v) => String(v).trim()],
            ["email", sql.NVarChar(255), (v) => String(v).trim().toLowerCase()],
            ["mobile", sql.VarChar(20), (v) => v || null],
            ["department", sql.NVarChar(100), (v) => v || null],
            ["designation", sql.NVarChar(100), (v) => v || null],
            ["joining_date", sql.Date, (v) => v || null],
            ["employee_type", sql.VarChar(50), (v) => v || null],
            ["alternate_mobile", sql.VarChar(20), (v) => v || null],
            ["gender", sql.VarChar(20), (v) => v || null],
            ["dob", sql.Date, (v) => v || null],
            ["salary", sql.Decimal(12, 2), (v) => {
                const n = Number(v);
                return v === "" || v === null || v === undefined || Number.isNaN(n) ? null : n;
            }],
            ["leave_balance", sql.Int, (v) => {
                const n = Number(v);
                return Number.isNaN(n) ? 0 : n;
            }],
            ["permanent_address", sql.NVarChar(sql.MAX), (v) => v || null],
            ["temporary_address", sql.NVarChar(sql.MAX), (v) => v || null],
            ["marital_status", sql.VarChar(50), (v) => v || null],
            ["status", sql.VarChar(20), (v) => v || null]
        ];

        for (const [column, type, transform] of fieldMap) {
            if (body[column] === undefined) {
                continue;
            }

            if (!(await hasColumn("Employee", column))) {
                continue;
            }

            request.input(column, type, transform(body[column]));
            assignments.push(`[${column}] = @${column}`);
        }

        if (trimmedPassword && await hasColumn("Employee", "password_hash")) {
            const passwordHash = await bcrypt.hash(trimmedPassword, 10);
            request.input("password_hash", sql.VarChar(255), passwordHash);
            assignments.push("[password_hash] = @password_hash");
        }

        if (!assignments.length) {
            return res.status(400).json({
                success: false,
                message: "No employee fields were provided for update."
            });
        }

        const result = await request.query(`
            UPDATE dbo.Employee
            SET ${assignments.join(", ")}
            WHERE emp_id = @targetEmpId;

            SELECT @@ROWCOUNT AS affected;
        `);

        if (result.recordset[0].affected === 0) {
            return res.status(404).json({
                success: false,
                message: "Employee not found."
            });
        }

        return res.json({
            success: true,
            message: "Employee updated successfully."
        });

    } catch (error) {
        console.error("Update employee error:", error.message);

        const duplicate = /duplicate|unique|primary key/i.test(error.message || "");

        return res.status(duplicate ? 409 : 400).json({
            success: false,
            message: duplicate
                ? "Another employee already uses this Employee ID or email."
                : "Unable to update employee.",
            error: error.message
        });
    }
});

// --------------------------------------------------
// DELETE EMPLOYEE
// --------------------------------------------------

app.delete("/api/employees/:empId", authenticate, requireAdmin, async (req, res) => {
    try {
        const targetEmpId = String(req.params.empId || "").trim();

        if (!targetEmpId) {
            return res.status(400).json({
                success: false,
                message: "Employee ID is required."
            });
        }

        const pool = await getPool();

        const result = await pool.request()
            .input("targetEmpId", sql.VarChar(50), targetEmpId)
            .query(`
                DELETE FROM dbo.Employee
                WHERE emp_id = @targetEmpId;

                SELECT @@ROWCOUNT AS affected;
            `);

        if (result.recordset[0].affected === 0) {
            return res.status(404).json({
                success: false,
                message: "Employee not found."
            });
        }

        return res.json({
            success: true,
            message: "Employee deleted successfully."
        });

    } catch (error) {
        console.error("Delete employee error:", error.message);

        const linked = /foreign key|reference|constraint/i.test(error.message || "");

        return res.status(linked ? 409 : 400).json({
            success: false,
            message: linked
                ? "This employee has linked records (leave/attendance) and cannot be deleted."
                : "Unable to delete employee.",
            error: error.message
        });
    }
});

// --------------------------------------------------
// GET LEAVE REQUESTS
// --------------------------------------------------

app.get("/api/leave-requests", authenticate, async (req, res) => {
    try {
        const pool = await getPool();

        let result;

        if (req.user.role === "admin") {
            result = await pool.request().query(`
                SELECT
                    lr.*,
                    e.first_name,
                    e.last_name,
                    e.email
                FROM dbo.LeaveRequest lr
                LEFT JOIN dbo.Employee e
                    ON e.emp_id = lr.emp_id
                ORDER BY lr.applied_at DESC
            `);
        } else {
            result = await pool.request()
                .input("empId", sql.VarChar(50), req.user.empId)
                .query(`
                    SELECT *
                    FROM dbo.LeaveRequest
                    WHERE emp_id = @empId
                    ORDER BY applied_at DESC
                `);
        }

        return res.json({
            success: true,
            leaveRequests: result.recordset
        });

    } catch (error) {
        console.error("Leave request error:", error.message);

        return res.status(500).json({
            success: false,
            message: "Unable to load leave requests.",
            error: error.message
        });
    }
});

// --------------------------------------------------
// APPLY LEAVE
// --------------------------------------------------

app.post("/api/apply-leave", authenticate, async (req, res) => {
    try {
        const {
            requestType,
            leaveType,
            fromDate,
            toDate,
            days,
            reason
        } = req.body;

        if (
            !["Leave", "Work From Home"].includes(requestType) ||
            !fromDate ||
            !toDate ||
            !reason
        ) {
            return res.status(400).json({
                success: false,
                message: "Valid leave request details are required."
            });
        }

        if (requestType === "Leave" && !leaveType) {
            return res.status(400).json({
                success: false,
                message: "Leave type is required."
            });
        }

        const start = new Date(fromDate);
        const end = new Date(toDate);

        if (
            Number.isNaN(start.getTime()) ||
            Number.isNaN(end.getTime()) ||
            end < start
        ) {
            return res.status(400).json({
                success: false,
                message: "Invalid leave dates."
            });
        }

        const calculatedDays =
            (Math.floor((Date.UTC(end.getFullYear(), end.getMonth(), end.getDate()) -
            Date.UTC(start.getFullYear(), start.getMonth(), start.getDate())) /
            86400000) + 1);

        const totalDays = days === undefined
            ? calculatedDays
            : Number(days);

        if (!Number.isFinite(totalDays) || totalDays <= 0) {
            return res.status(400).json({
                success: false,
                message: "Leave days must be greater than zero."
            });
        }

        const pool = await getPool();

        const employeeResult = await pool.request()
            .input("empId", sql.VarChar(50), req.user.empId)
            .query(`
                SELECT id, emp_id
                FROM dbo.Employee
                WHERE emp_id = @empId
            `);

        const employee = employeeResult.recordset[0];

        if (!employee) {
            return res.status(400).json({
                success: false,
                message: "Employee record not found."
            });
        }

        const request = pool.request()
            .input("employee_id", sql.BigInt, employee.id)
            .input("emp_id", sql.VarChar(50), req.user.empId)
            .input("request_type", sql.VarChar(50), requestType)
            .input("leave_type", sql.NVarChar(100),
                requestType === "Leave" ? leaveType : null)
            .input("from_date", sql.Date, fromDate)
            .input("to_date", sql.Date, toDate)
            .input("days", sql.Decimal(5, 2), totalDays)
            .input("reason", sql.NVarChar(sql.MAX), reason);

        const result = await request.query(`
            INSERT INTO dbo.LeaveRequest (
                employee_id,
                emp_id,
                request_type,
                leave_type,
                from_date,
                to_date,
                days,
                reason
            )
            OUTPUT INSERTED.leave_request_id,
                   INSERTED.status,
                   INSERTED.applied_at
            VALUES (
                @employee_id,
                @emp_id,
                @request_type,
                @leave_type,
                @from_date,
                @to_date,
                @days,
                @reason
            )
        `);

        return res.status(201).json({
            success: true,
            message: "Leave request submitted successfully.",
            leaveRequest: result.recordset[0]
        });

    } catch (error) {
        console.error("Apply leave error:", error.message);

        return res.status(500).json({
            success: false,
            message: "Unable to submit leave request.",
            error: error.message
        });
    }
});

// --------------------------------------------------
// APPROVE OR REJECT LEAVE
// --------------------------------------------------

app.patch(
    "/api/leave-requests/:leaveId/status",
    authenticate,
    requireAdmin,
    async (req, res) => {
        try {
            const leaveId = Number(req.params.leaveId);
            const { status, admin_remarks } = req.body;

            if (
                !Number.isInteger(leaveId) ||
                leaveId <= 0 ||
                !["Approved", "Rejected"].includes(status)
            ) {
                return res.status(400).json({
                    success: false,
                    message: "Valid leave request ID and status are required."
                });
            }

            const pool = await getPool();

            const result = await pool.request()
                .input("leaveId", sql.BigInt, leaveId)
                .input("status", sql.VarChar(50), status)
                .input("remarks", sql.NVarChar(sql.MAX), admin_remarks || null)
                .query(`
                    UPDATE dbo.LeaveRequest
                    SET
                        status = @status,
                        admin_remarks = @remarks,
                        reviewed_at = SYSUTCDATETIME()
                    WHERE leave_request_id = @leaveId;

                    SELECT @@ROWCOUNT AS affected;
                `);

            if (result.recordset[0].affected === 0) {
                return res.status(404).json({
                    success: false,
                    message: "Leave request not found."
                });
            }

            return res.json({
                success: true,
                message: `Leave request ${status.toLowerCase()} successfully.`,
                leaveId,
                status
            });

        } catch (error) {
            console.error("Leave approval error:", error.message);

            return res.status(500).json({
                success: false,
                message: "Unable to update leave request.",
                error: error.message
            });
        }
    }
);

// --------------------------------------------------
// ATTENDANCE - READ ONLY UNTIL COLUMNS ARE VERIFIED
// --------------------------------------------------

app.get("/api/attendance", authenticate, async (req, res) => {
    try {
        const pool = await getPool();

        const hasEmpId = await hasColumn("Attendance", "emp_id");

        let result;

        if (req.user.role === "admin") {
            result = await pool.request().query(`
                SELECT *
                FROM dbo.Attendance
            `);
        } else if (hasEmpId) {
            result = await pool.request()
                .input("empId", sql.VarChar(50), req.user.empId)
                .query(`
                    SELECT *
                    FROM dbo.Attendance
                    WHERE emp_id = @empId
                `);
        } else {
            return res.status(501).json({
                success: false,
                message: "Attendance employee relationship needs to be configured using the actual table columns."
            });
        }

        return res.json({
            success: true,
            attendance: result.recordset
        });

    } catch (error) {
        console.error("Attendance error:", error.message);

        return res.status(500).json({
            success: false,
            message: "Unable to load attendance.",
            error: error.message
        });
    }
});

// --------------------------------------------------
// ADMIN DETAILS
// --------------------------------------------------

app.get("/api/admins", authenticate, requireAdmin, async (req, res) => {
    try {
        const pool = await getPool();

        const result = await pool.request().query(`
            SELECT
                id,
                admin_id,
                admin_name,
                email,
                phone,
                created_at
            FROM dbo.Admin
            ORDER BY id
        `);

        return res.json({
            success: true,
            admins: result.recordset
        });

    } catch (error) {
        console.error("Admin details error:", error.message);

        return res.status(500).json({
            success: false,
            message: "Unable to load admins."
        });
    }
});

// --------------------------------------------------
// EMAIL CONFIGURATION
// --------------------------------------------------

const getEmailTransporter = () => {
    const { EMAIL_USER, EMAIL_PASS } = process.env;

    if (!EMAIL_USER || !EMAIL_PASS) {
        throw new Error("Email service is not configured.");
    }

    return nodemailer.createTransport({
        service: "gmail",
        auth: {
            user: EMAIL_USER,
            pass: EMAIL_PASS
        }
    });
};

app.post("/api/resource-request", async (req, res) => {
    try {
        const { name, email, company, resourceName, consent } = req.body;

        if (!name || !email || !resourceName || !consent) {
            return res.status(400).json({
                success: false,
                message: "Required fields are missing."
            });
        }

        const transporter = getEmailTransporter();

        await transporter.sendMail({
            from: process.env.EMAIL_USER,
            to: process.env.ADMIN_EMAIL || process.env.EMAIL_USER,
            replyTo: email,
            subject: `Guide request: ${resourceName}`,
            text: [
                `Name: ${name}`,
                `Email: ${email}`,
                `Company: ${company || "-"}`,
                `Resource: ${resourceName}`,
                `Consent: ${consent}`
            ].join("\n")
        });

        return res.json({
            success: true,
            message: "Resource request email sent."
        });

    } catch (error) {
        console.error("Resource email error:", error.message);

        return res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// --------------------------------------------------
// CONTACT FORM
// --------------------------------------------------

app.post("/api/contact", async (req, res) => {
    try {
        const { name, email, company, phone, message } = req.body;

        if (
            !name ||
            !email ||
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
            !message
        ) {
            return res.status(400).json({
                success: false,
                message: "Valid contact details are required."
            });
        }

        const transporter = getEmailTransporter();

        const adminEmail = process.env.ADMIN_EMAIL;

        if (!adminEmail) {
            return res.status(500).json({
                success: false,
                message: "ADMIN_EMAIL is not configured."
            });
        }

        await transporter.sendMail({
            from: process.env.EMAIL_USER,
            to: adminEmail,
            replyTo: email,
            subject: "New Website Enquiry",
            text: `
Name: ${name}
Email: ${email}
Company: ${company || "-"}
Phone: ${phone || "-"}
Message: ${message}
            `
        });

        return res.json({
            success: true,
            message: "Contact email sent successfully."
        });

    } catch (error) {
        console.error("Contact email error:", error.message);

        return res.status(500).json({
            success: false,
            message: "Unable to send contact email."
        });
    }
});

// --------------------------------------------------
// HEALTH CHECK
// --------------------------------------------------

app.get("/", (req, res) => {
    res.json({
        success: true,
        message: "Employee Management Portal API is running."
    });
});

app.get("/api/health", async (req, res) => {
    try {
        const pool = await getPool();

        const result = await pool.request().query(`
            SELECT
                @@SERVERNAME AS ServerName,
                DB_NAME() AS DatabaseName
        `);

        return res.json({
            success: true,
            message: "SQL Server connected successfully.",
            server: result.recordset[0].ServerName,
            database: result.recordset[0].DatabaseName
        });

    } catch (error) {
        return res.status(500).json({
            success: false,
            message: "Database connection failed.",
            error: error.message
        });
    }
});

// --------------------------------------------------
// SERVER START
// --------------------------------------------------

const startServer = async () => {
    try {
        await getPool();

        console.log("SQL Server connected successfully.");
        console.log("Database: DBSOL");

        app.listen(PORT, () => {
            console.log(`Server running at http://localhost:${PORT}`);
        });

    } catch (error) {
        console.error("Server startup failed:", error.message);
        process.exit(1);
    }
};

startServer();

export default app;
