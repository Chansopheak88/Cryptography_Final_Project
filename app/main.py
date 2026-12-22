from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api import routes
from app.db.connection import init_db


@asynccontextmanager
async def lifespan(app):
    routes.get_keys()  # fail early if keys are missing
    init_db()
    yield


app = FastAPI(title="Telegram File Security Monitor API", lifespan=lifespan)
app.include_router(routes.router)
