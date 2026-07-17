import os
import base64
from dotenv import load_dotenv

from fastapi import FastAPI, HTTPException, Depends
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from sqlalchemy import create_engine, Column, Integer, String, Text, Boolean
from sqlalchemy.orm import sessionmaker, declarative_base, Session

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --------------------------------
# Load ENV
# --------------------------------
load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL not set in dev.env")

# --------------------------------
# Database
# --------------------------------
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False}
    if DATABASE_URL.startswith("sqlite") else {}
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# --------------------------------
# Model
# --------------------------------
class Message(Base):
    __tablename__ = "messages"

    id = Column(Integer, primary_key=True, index=True)
    key = Column(String(64), unique=True, index=True, nullable=False)
    salt = Column(String, nullable=False)
    iv = Column(String, nullable=False)
    ciphertext = Column(Text, nullable=False)
    seen = Column(Boolean, default=False, nullable=False)

Base.metadata.create_all(bind=engine)

# --------------------------------
# Crypto
# --------------------------------
def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
    )
    return kdf.derive(password.encode())


def encrypt_message(message: str, password: str):
    salt = os.urandom(16)
    iv = os.urandom(12)

    key = derive_key(password, salt)
    aes = AESGCM(key)

    ciphertext = aes.encrypt(iv, message.encode(), None)

    return {
        "salt": base64.b64encode(salt).decode(),
        "iv": base64.b64encode(iv).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode()
    }


def decrypt_message(row: Message, password: str) -> str:
    salt = base64.b64decode(row.salt)
    iv = base64.b64decode(row.iv)
    ciphertext = base64.b64decode(row.ciphertext)

    key = derive_key(password, salt)
    aes = AESGCM(key)

    return aes.decrypt(iv, ciphertext, None).decode()

# --------------------------------
# FastAPI
# --------------------------------
app = FastAPI()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# --------------------------------
# Schemas
# --------------------------------
class SaveRequest(BaseModel):
    key: str
    message: str

# --------------------------------
# Routes
# --------------------------------
@app.get("/")
def root():
    return JSONResponse(status_code=200, content={"detail": "Running"})


@app.post("/save")
def save_message(data: SaveRequest, db: Session = Depends(get_db)):
    encrypted = encrypt_message(data.message, data.key)

    msg = db.query(Message).filter(Message.key == data.key).first()

    if msg:
        # Overwrite existing message
        msg.salt = encrypted["salt"]
        msg.iv = encrypted["iv"]
        msg.ciphertext = encrypted["ciphertext"]
        msg.seen = False   # reset seen
    else:
        msg = Message(
            key=data.key,
            salt=encrypted["salt"],
            iv=encrypted["iv"],
            ciphertext=encrypted["ciphertext"],
            seen=False
        )
        db.add(msg)

    db.commit()
    return {"message": "Message encrypted and stored successfully."}


@app.get("/get")
def get_message(key: str, db: Session = Depends(get_db)):
    msg = db.query(Message).filter(Message.key == key).first()

    if not msg:
        raise HTTPException(status_code=404, detail="No message found")

    try:
        decrypted = decrypt_message(msg, key)

        # Mark as seen
        msg.seen = True
        db.commit()

        return {
            "message": decrypted,
            "seen": True
        }

    except Exception:
        raise HTTPException(status_code=401, detail="Invalid key")
