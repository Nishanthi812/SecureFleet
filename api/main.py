from fastapi import FastAPI

from api.database import Base, engine
from api.routes import vehicles, groups, messages, revocations

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="SecureFleet API",
    description="Secure group communication and revocation management for vehicular networks.",
    version="1.0.0",
)

app.include_router(vehicles.router)
app.include_router(groups.router)
app.include_router(messages.router)
app.include_router(revocations.router)


@app.get("/")
def root():
    return {
        "project": "SecureFleet",
        "status": "running",
        "message": "SecureFleet API is operational",
    }


@app.get("/health")
def health():
    return {"status": "healthy"}
