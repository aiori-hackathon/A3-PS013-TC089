from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from .api.routes import router
from .config.settings import GENERATOR_CORS

app = FastAPI(title="VIGILANCE Log Generator", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=GENERATOR_CORS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(router, prefix="/api")

@app.get("/")
def root():
    return {"service": "VIGILANCE Log Generator", "status": "ok"}
