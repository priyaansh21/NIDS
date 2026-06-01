import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from .api_routes import router
from .config import settings
from .controller import NIDSController
from .database import init_db
from .detection_engine import DetectionEngine, GeoLocator
from .ml_model import HybridMLModel

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize database
    init_db()
    
    # Initialize components
    ml_model = HybridMLModel(settings.model_path)
    ml_model.ensure_ready()
    
    geo_locator = GeoLocator(enabled=settings.online_geoip_enabled)
    detection_engine = DetectionEngine(ml_model=ml_model, geo_locator=geo_locator)
    
    controller = NIDSController(detection_engine=detection_engine)
    controller.bind_loop(asyncio.get_running_loop())
    
    app.state.controller = controller
    
    logger.info("SentinelSphere NIDS Backend Started")
    yield
    # Cleanup
    controller.stop_capture()
    logger.info("SentinelSphere NIDS Backend Shutting Down")

app = FastAPI(
    title=settings.app_name,
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.frontend_origin, "http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:4173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.websocket("/ws/stream")
async def websocket_endpoint(websocket: WebSocket):
    await app.state.controller.manager.connect(websocket)
    try:
        while True:
            # Keep connection alive
            await websocket.receive_text()
    except WebSocketDisconnect:
        app.state.controller.manager.disconnect(websocket)

app.include_router(router)

@app.get("/")
async def root():
    return {"status": "online", "message": "SentinelSphere NIDS API is running"}
