from fastapi import FastAPI, APIRouter, HTTPException, Depends, status, UploadFile, File
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field, ConfigDict, EmailStr
from typing import List, Optional, Dict, Any
import uuid
from datetime import datetime, timezone, timedelta
from passlib.context import CryptContext
from jose import JWTError, jwt
import cloudinary
import cloudinary.uploader
import random


ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# JWT settings
SECRET_KEY = os.environ.get('JWT_SECRET', 'your-secret-key-change-in-production')
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24 * 7  # 7 days

# Cloudinary config (optional - will be set when credentials provided)
cloudinary_cloud_name = os.environ.get('CLOUDINARY_CLOUD_NAME', '')
cloudinary_api_key = os.environ.get('CLOUDINARY_API_KEY', '')
cloudinary_api_secret = os.environ.get('CLOUDINARY_API_SECRET', '')

if cloudinary_cloud_name and cloudinary_api_key and cloudinary_api_secret:
    cloudinary.config(
        cloud_name=cloudinary_cloud_name,
        api_key=cloudinary_api_key,
        api_secret=cloudinary_api_secret
    )

security = HTTPBearer()

# Create the main app
app = FastAPI()

# Create a router with the /api prefix
api_router = APIRouter(prefix="/api")


# ============= MODELS =============

class UserCreate(BaseModel):
    name: str
    email: EmailStr
    password: str
    role: Optional[str] = "user"  # user, admin, staff

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class User(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    name: str
    email: EmailStr
    role: str
    created_at: str

class Token(BaseModel):
    access_token: str
    token_type: str
    user: User

class MenuItemCreate(BaseModel):
    name: str
    category: str  # Breakfast, Lunch, Snacks, Beverages
    price: float
    description: str
    image_url: Optional[str] = ""
    available: bool = True

class MenuItem(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    name: str
    category: str
    price: float
    description: str
    image_url: str
    available: bool
    created_at: str

class OrderItem(BaseModel):
    menu_id: str
    name: str
    price: float
    quantity: int

class OrderCreate(BaseModel):
    items: List[OrderItem]
    payment_method: str  # "Cash" or "Online"

class Order(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    user_id: str
    user_name: str
    items: List[Dict[str, Any]]
    total_amount: float
    payment_method: str
    status: str  # Pending, Preparing, Ready, Completed
    token_id: str
    created_at: str

class OrderStatusUpdate(BaseModel):
    status: str

class FeedbackCreate(BaseModel):
    menu_id: str
    rating: int  # 1-5
    comment: str

class Feedback(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    user_id: str
    user_name: str
    menu_id: str
    rating: int
    comment: str
    created_at: str

class ImageUpload(BaseModel):
    image_url: str


# ============= HELPER FUNCTIONS =============

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: str = payload.get("sub")
        if user_id is None:
            raise HTTPException(status_code=401, detail="Invalid authentication credentials")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid authentication credentials")
    
    user = await db.users.find_one({"id": user_id}, {"_id": 0})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return user

async def get_admin_user(current_user: dict = Depends(get_current_user)) -> dict:
    if current_user["role"] not in ["admin", "staff"]:
        raise HTTPException(status_code=403, detail="Not authorized")
    return current_user

def generate_token_id() -> str:
    return str(random.randint(10000, 99999))


# ============= AUTH ROUTES =============

@api_router.post("/auth/register", response_model=Token)
async def register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"email": user_data.email})
    if existing_user:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    # Create user
    user_id = str(uuid.uuid4())
    user_dict = {
        "id": user_id,
        "name": user_data.name,
        "email": user_data.email,
        "password_hash": hash_password(user_data.password),
        "role": user_data.role,
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    
    await db.users.insert_one(user_dict)
    
    # Create token
    access_token = create_access_token(data={"sub": user_id})
    
    user_response = User(
        id=user_id,
        name=user_data.name,
        email=user_data.email,
        role=user_data.role,
        created_at=user_dict["created_at"]
    )
    
    return Token(access_token=access_token, token_type="bearer", user=user_response)

@api_router.post("/auth/login", response_model=Token)
async def login(credentials: UserLogin):
    user = await db.users.find_one({"email": credentials.email}, {"_id": 0})
    if not user or not verify_password(credentials.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    
    access_token = create_access_token(data={"sub": user["id"]})
    
    user_response = User(
        id=user["id"],
        name=user["name"],
        email=user["email"],
        role=user["role"],
        created_at=user["created_at"]
    )
    
    return Token(access_token=access_token, token_type="bearer", user=user_response)

@api_router.get("/auth/me", response_model=User)
async def get_me(current_user: dict = Depends(get_current_user)):
    return User(**current_user)


# ============= MENU ROUTES =============

@api_router.get("/menu", response_model=List[MenuItem])
async def get_menu(category: Optional[str] = None):
    query = {}
    if category:
        query["category"] = category
    
    items = await db.menu_items.find(query, {"_id": 0}).to_list(1000)
    return items

@api_router.get("/menu/{item_id}", response_model=MenuItem)
async def get_menu_item(item_id: str):
    item = await db.menu_items.find_one({"id": item_id}, {"_id": 0})
    if not item:
        raise HTTPException(status_code=404, detail="Item not found")
    return item

@api_router.post("/menu", response_model=MenuItem)
async def create_menu_item(item_data: MenuItemCreate, current_user: dict = Depends(get_admin_user)):
    item_id = str(uuid.uuid4())
    item_dict = {
        "id": item_id,
        **item_data.model_dump(),
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    
    await db.menu_items.insert_one(item_dict)
    return MenuItem(**item_dict)

@api_router.put("/menu/{item_id}", response_model=MenuItem)
async def update_menu_item(item_id: str, item_data: MenuItemCreate, current_user: dict = Depends(get_admin_user)):
    result = await db.menu_items.update_one(
        {"id": item_id},
        {"$set": item_data.model_dump()}
    )
    
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Item not found")
    
    updated_item = await db.menu_items.find_one({"id": item_id}, {"_id": 0})
    return MenuItem(**updated_item)

@api_router.delete("/menu/{item_id}")
async def delete_menu_item(item_id: str, current_user: dict = Depends(get_admin_user)):
    result = await db.menu_items.delete_one({"id": item_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Item not found")
    return {"message": "Item deleted successfully"}

@api_router.post("/menu/upload-image", response_model=ImageUpload)
async def upload_image(file: UploadFile = File(...), current_user: dict = Depends(get_admin_user)):
    if not cloudinary_cloud_name:
        raise HTTPException(status_code=400, detail="Cloudinary not configured")
    
    try:
        result = cloudinary.uploader.upload(file.file)
        return ImageUpload(image_url=result["secure_url"])
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Upload failed: {str(e)}")


# ============= ORDER ROUTES =============

@api_router.post("/orders", response_model=Order)
async def create_order(order_data: OrderCreate, current_user: dict = Depends(get_current_user)):
    if not order_data.items:
        raise HTTPException(status_code=400, detail="Order must contain at least one item")
    
    # Calculate total
    total_amount = sum(item.price * item.quantity for item in order_data.items)
    
    order_id = str(uuid.uuid4())
    order_dict = {
        "id": order_id,
        "user_id": current_user["id"],
        "user_name": current_user["name"],
        "items": [item.model_dump() for item in order_data.items],
        "total_amount": total_amount,
        "payment_method": order_data.payment_method,
        "status": "Pending",
        "token_id": generate_token_id(),
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    
    await db.orders.insert_one(order_dict)
    return Order(**order_dict)

@api_router.get("/orders", response_model=List[Order])
async def get_orders(current_user: dict = Depends(get_current_user)):
    if current_user["role"] in ["admin", "staff"]:
        # Admin/staff sees all orders
        orders = await db.orders.find({}, {"_id": 0}).sort("created_at", -1).to_list(1000)
    else:
        # Users see only their orders
        orders = await db.orders.find({"user_id": current_user["id"]}, {"_id": 0}).sort("created_at", -1).to_list(1000)
    return orders

@api_router.get("/orders/{order_id}", response_model=Order)
async def get_order(order_id: str, current_user: dict = Depends(get_current_user)):
    order = await db.orders.find_one({"id": order_id}, {"_id": 0})
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    
    # Check authorization
    if current_user["role"] not in ["admin", "staff"] and order["user_id"] != current_user["id"]:
        raise HTTPException(status_code=403, detail="Not authorized")
    
    return Order(**order)

@api_router.patch("/orders/{order_id}/status", response_model=Order)
async def update_order_status(order_id: str, status_data: OrderStatusUpdate, current_user: dict = Depends(get_admin_user)):
    result = await db.orders.update_one(
        {"id": order_id},
        {"$set": {"status": status_data.status}}
    )
    
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Order not found")
    
    updated_order = await db.orders.find_one({"id": order_id}, {"_id": 0})
    return Order(**updated_order)


# ============= FEEDBACK ROUTES =============

@api_router.post("/feedback", response_model=Feedback)
async def create_feedback(feedback_data: FeedbackCreate, current_user: dict = Depends(get_current_user)):
    if feedback_data.rating < 1 or feedback_data.rating > 5:
        raise HTTPException(status_code=400, detail="Rating must be between 1 and 5")
    
    feedback_id = str(uuid.uuid4())
    feedback_dict = {
        "id": feedback_id,
        "user_id": current_user["id"],
        "user_name": current_user["name"],
        "menu_id": feedback_data.menu_id,
        "rating": feedback_data.rating,
        "comment": feedback_data.comment,
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    
    await db.feedbacks.insert_one(feedback_dict)
    return Feedback(**feedback_dict)

@api_router.get("/feedback/{menu_id}", response_model=List[Feedback])
async def get_feedback(menu_id: str):
    feedbacks = await db.feedbacks.find({"menu_id": menu_id}, {"_id": 0}).sort("created_at", -1).to_list(1000)
    return feedbacks


# ============= ADMIN ROUTES =============

@api_router.get("/admin/dashboard")
async def get_dashboard(current_user: dict = Depends(get_admin_user)):
    # Total users
    total_users = await db.users.count_documents({"role": "user"})
    
    # Total orders
    total_orders = await db.orders.count_documents({})
    
    # Total revenue
    orders = await db.orders.find({}, {"_id": 0, "total_amount": 1}).to_list(10000)
    total_revenue = sum(order["total_amount"] for order in orders)
    
    # Orders by status
    pending_orders = await db.orders.count_documents({"status": "Pending"})
    preparing_orders = await db.orders.count_documents({"status": "Preparing"})
    ready_orders = await db.orders.count_documents({"status": "Ready"})
    completed_orders = await db.orders.count_documents({"status": "Completed"})
    
    # Most ordered items
    all_orders = await db.orders.find({}, {"_id": 0, "items": 1}).to_list(10000)
    item_count = {}
    for order in all_orders:
        for item in order["items"]:
            menu_id = item["menu_id"]
            if menu_id not in item_count:
                item_count[menu_id] = {"name": item["name"], "count": 0}
            item_count[menu_id]["count"] += item["quantity"]
    
    top_items = sorted(item_count.items(), key=lambda x: x[1]["count"], reverse=True)[:5]
    
    return {
        "total_users": total_users,
        "total_orders": total_orders,
        "total_revenue": round(total_revenue, 2),
        "pending_orders": pending_orders,
        "preparing_orders": preparing_orders,
        "ready_orders": ready_orders,
        "completed_orders": completed_orders,
        "top_items": [{"name": item[1]["name"], "count": item[1]["count"]} for item in top_items]
    }

@api_router.get("/admin/users", response_model=List[User])
async def get_all_users(current_user: dict = Depends(get_admin_user)):
    users = await db.users.find({}, {"_id": 0, "password_hash": 0}).to_list(1000)
    return users


# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()
