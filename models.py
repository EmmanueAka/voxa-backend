from datetime import datetime, timezone
from typing import Optional

from sqlmodel import Field, Session, SQLModel, create_engine
from sqlalchemy import text
import os




DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./voxa_auth.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://") and "+psycopg" not in DATABASE_URL:
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)


is_sqlite = DATABASE_URL.startswith("sqlite")
connect_args = {"check_same_thread": False} if is_sqlite else {}

engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True,)

def utc_now() -> datetime:
    return datetime.now(timezone.utc)

class OtpSession(SQLModel, table=True):
    phone_number: str = Field(primary_key=True)
    code: str
    channel: str
    expires_at: datetime
    verified: bool = False


class User(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    phone_number: str = Field(unique=True, index=True)
    auth_token: Optional[str] = None
    display_name: Optional[str] = None
    avatar_url: Optional[str] = None
    low_bandwidth: bool = Field(default=True)
    joined_circles: str = Field(default="[]")
    expo_push_token: Optional[str] = None

class ActivityLog(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    room_id: str = Field(index=True)
    room_title: str
    circle: str = Field(default="Morning Prayer Circle")
    actor_phone: str = Field(index=True)
    actor_name: str
    action: str
    created_at: datetime = Field(default_factory=utc_now)

class PrayerRoom(SQLModel, table=True):
    id: str = Field(primary_key=True)
    title: str
    host_name: str
    host_phone: str
    topic: str = "Prayer & Devotion"
    circle: str = "Morning Prayer Circle"
    status: str = "live"
    listeners: int = 1
    ended_at: Optional[datetime] = None
    host_moderation: bool = True
    low_bandwidth: bool = True
    schedule_label: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


def init_db():
    SQLModel.metadata.create_all(engine)
    bool_true = "1" if DATABASE_URL.startswith("sqlite") else "TRUE"
    statements = [
        f'ALTER TABLE "user" ADD COLUMN low_bandwidth BOOLEAN DEFAULT {bool_true}',
        'ALTER TABLE "user" ADD COLUMN joined_circles TEXT DEFAULT \'[]\'',
        'ALTER TABLE "user" ADD COLUMN expo_push_token TEXT',
        'ALTER TABLE "user" ADD COLUMN avatar_url TEXT',
        f"ALTER TABLE prayerroom ADD COLUMN low_bandwidth BOOLEAN DEFAULT {bool_true}",
        "ALTER TABLE prayerroom ADD COLUMN schedule_label TEXT",
        "ALTER TABLE prayerroom ADD COLUMN ended_at TIMESTAMP",
    ]
    for statement in statements:
        try:
            with engine.begin() as conn:
                conn.execute(text(statement))
        except Exception:
            pass


def get_session():
    with Session(engine) as session:
        yield session

