"""RFC 7807 Problem Details helpers and domain errors."""

from __future__ import annotations

from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse


class ApiProblem(Exception):
    def __init__(
        self,
        status: int,
        title: str,
        detail: str,
        error_type: str,
        errors: list[dict[str, Any]] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(detail)
        self.status = status
        self.title = title
        self.detail = detail
        self.error_type = error_type
        self.errors = errors or []
        self.headers = headers or {}


def problem_response(request: Request, problem: ApiProblem) -> JSONResponse:
    body: dict[str, Any] = {
        "type": f"https://api.breachalert.dev/errors/{problem.error_type}",
        "title": problem.title,
        "status": problem.status,
        "detail": problem.detail,
        "instance": request.url.path,
        "error_type": problem.error_type,
    }
    if problem.errors:
        body["errors"] = problem.errors
    return JSONResponse(status_code=problem.status, content=body, headers=problem.headers or None)


def validation_problem(errors: list[dict[str, Any]]) -> ApiProblem:
    return ApiProblem(
        status=422,
        title="Validation Error",
        detail="Request body failed validation",
        error_type="validation-error",
        errors=errors,
    )


def auth_required() -> ApiProblem:
    return ApiProblem(401, "Authentication Required", "Authentication required", "authentication-required")


def forbidden(detail: str = "Access denied") -> ApiProblem:
    return ApiProblem(403, "Forbidden", detail, "authorization-failed")


def not_found(detail: str = "Resource not found") -> ApiProblem:
    return ApiProblem(404, "Not Found", detail, "not-found")


def service_unavailable(detail: str = "Service temporarily unavailable") -> ApiProblem:
    return ApiProblem(503, "Service Unavailable", detail, "service-unavailable")
