
import dotenv from "dotenv";
import sql from "mssql/msnodesqlv8.js";

dotenv.config();

const odbcDriver = process.env.DB_ODBC_DRIVER || "ODBC Driver 17 for SQL Server";
const server = process.env.DB_SERVER || "localhost";
const database = process.env.DB_NAME || "DBSOL";

const config = {
    connectionString:
        `Driver={${odbcDriver}};Server=${server};Database=${database};Trusted_Connection=Yes;TrustServerCertificate=Yes;`,
    pool: {
        max: 10,
        min: 0,
        idleTimeoutMillis: 30000
    }
};

const poolPromise = new sql.ConnectionPool(config)
    .connect()
    .then(pool => {
        console.log("SQL Server connected successfully!");
        console.log("Server:", config.server);
        console.log("Database:", config.database);
        return pool;
    })
    .catch(error => {
        console.error("SQL Server connection failed:", error.message);
        throw error;
    });

export { sql, poolPromise };
