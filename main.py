from fastapi import FastAPI

from blast_radius.router import router as blast_radius_router
from cargo.router import router as cargo_router
from lens.router import router

app = FastAPI(title="LENS", version="0.1.0")
app.include_router(router)
app.include_router(cargo_router)
app.include_router(blast_radius_router)