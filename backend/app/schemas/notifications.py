"""Notification / outbox schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class NotificationResponse(BaseModel):
    id: str
    watch_id: str
    breach_name: str
    channel: Literal["email", "sms"]
    status: Literal["pending", "delivered", "failed"]
    created_at: datetime
    delivered_at: datetime | None = None
    attempts: int = 0


class NotificationListResponse(BaseModel):
    items: list[NotificationResponse]
