"""BreachAlert service layer (Milestone 4)."""
from backend.app.services.auth import register, login
from backend.app.services.watches import WatchService, VerificationService
from backend.app.services.deletion import delete_watch, delete_account

__all__ = ["register", "login", "WatchService", "VerificationService", "delete_watch", "delete_account"]
