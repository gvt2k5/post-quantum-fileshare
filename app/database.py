"""PostgreSQL persistence configuration; package ciphertext remains on disk."""
import os
from sqlalchemy import create_engine, String, DateTime, ForeignKey
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.sql import func
DATABASE_URL=os.getenv("DATABASE_URL","sqlite:///./pq_transfer.db")
engine=create_engine(DATABASE_URL, pool_pre_ping=True)
class Base(DeclarativeBase): pass
class User(Base):
 __tablename__="users"; id:Mapped[int]=mapped_column(primary_key=True); username:Mapped[str]=mapped_column(String(128),unique=True); password_hash:Mapped[str]=mapped_column(String(256)); created_at:Mapped[object]=mapped_column(DateTime,server_default=func.now())
class Transfer(Base):
 __tablename__="transfers"; id:Mapped[str]=mapped_column(String(36),primary_key=True); owner_id:Mapped[int]=mapped_column(ForeignKey("users.id")); filename:Mapped[str]=mapped_column(String(255)); crypto_mode:Mapped[str]=mapped_column(String(32)); sha256:Mapped[str]=mapped_column(String(64)); status:Mapped[str]=mapped_column(String(64)); created_at:Mapped[object]=mapped_column(DateTime,server_default=func.now())
def initialize(): Base.metadata.create_all(engine)
