"""NETRA FastAPI Application Entrypoint."""
import logging
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import CORS_ORIGINS, DB_PATH
from app.database.db import init_db
from app.api.routes import router

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("netra")

app = FastAPI(
    title="NETRA API",
    description="ML-Powered Intelligent Network Traffic Monitoring and Management System",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

schema_report = init_db()
if schema_report.get("columns_added"):
    logger.info("NETRA migrated database schema at %s: added columns %s", DB_PATH, schema_report["columns_added"])
else:
    logger.info("NETRA database schema verified at %s (%s tables)", DB_PATH, schema_report.get("tables_verified"))

app.include_router(router)
