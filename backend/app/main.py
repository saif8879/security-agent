from fastapi import FastAPI

app = FastAPI(
    title="Hermes Security API",
    description="AI-powered Cybersecurity Operations Platform",
    version="0.1.0",
)


@app.get("/")
async def root():
    return {
        "name": "Hermes Security",
        "version": "0.1.0",
        "status": "running",
    }


@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "service": "hermes-security-api",
    }
