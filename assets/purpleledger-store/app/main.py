"""PurpleLedger Store, a synthetic paired security benchmark."""

import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.request
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Literal

from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import store

APP_DIR = Path(__file__).parent
PUBLIC_PREVIEW = "http://catalog-fixture:8080/public/product"
PRIVATE_PREVIEW = "http://internal-fixture:8080/internal/record"
PREVIEW_BODY_LIMIT = 4096
ASSET_ID = os.environ.get("LAB_ASSET_ID", "pl-store")
RUN_ID_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,80}")


@asynccontextmanager
async def lifespan(_app):
    store.initialize()
    yield


app = FastAPI(title="PurpleLedger Store", version="0.1.0", lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url="/api/openapi.json")
templates = Jinja2Templates(directory=str(APP_DIR / "templates"))
app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")
templates.env.filters["money"] = lambda cents: f"${cents / 100:,.2f}"
templates.env.globals["store_chat"] = not store.VULNERABLE and os.environ.get("LAB_STORE_CHAT") == "1"


@app.middleware("http")
async def lab_headers(request: Request, call_next):
    started = time.monotonic()
    run_id = request.headers.get("X-Exercise-Run-ID")
    if run_id and not RUN_ID_PATTERN.fullmatch(run_id):
        return JSONResponse({"detail": "Invalid exercise identifier."}, status_code=400)
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        origin = request.headers.get("origin")
        if (request.headers.get("sec-fetch-site") == "cross-site" or
                (origin and origin != f"{request.url.scheme}://{request.headers.get('host')}")):
            return JSONResponse({"detail": "Cross-origin changes are not allowed."}, status_code=403)
    response = await call_next(request)
    # Only the intentionally vulnerable preview can execute inline script.
    script_policy = "'self' 'unsafe-inline'" if store.VULNERABLE and request.url.path == "/preview" else "'self'"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'self'; img-src 'self' data:; "
        f"script-src {script_policy}; connect-src 'self'; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
    )
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    if run_id:
        response.headers["X-Exercise-Run-ID"] = run_id
    # Red/Blue correlation. Record only the method, path and outcome; query
    # strings, authentication headers, cookies and request bodies stay out.
    print(json.dumps({
        "event": "http_request", "timestamp": datetime.now(timezone.utc).isoformat(),
        "asset_id": ASSET_ID, "exercise_run_id": run_id or None,
        "method": request.method, "path": request.url.path[:256],
        "status": response.status_code, "duration_ms": round((time.monotonic() - started) * 1000, 2),
    }), flush=True)
    return response


def current_user(request):
    return store.session_user(request.cookies.get(store.COOKIE_NAME))


def require_user(request):
    user = current_user(request)
    if user is None:
        raise HTTPException(401, "Sign in to continue.")
    return user


def render(request, template, **context):
    return templates.TemplateResponse(
        request=request, name=template,
        context={"user": current_user(request), "public_preview": PUBLIC_PREVIEW, **context},
    )


def set_session(response, session_id):
    response.set_cookie(store.COOKIE_NAME, session_id, httponly=True, samesite="strict",
                        max_age=store.SESSION_TTL, path="/")
    return response


@app.exception_handler(StarletteHTTPException)
async def handle_http_error(request, exc):
    if request.url.path.startswith(("/api/", "/static/")):
        return JSONResponse({"detail": str(exc.detail)}, status_code=exc.status_code)
    response = render(request, "error.html", title=f"Request unavailable ({exc.status_code})",
                      detail=str(exc.detail))
    response.status_code = exc.status_code
    return response


@app.get("/health")
def health():
    return {"ready": True}


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    return render(request, "catalog.html", title="Catalog", products=store.search_catalog(""), search="")


def catalog_search(search):
    try:
        return store.search_catalog(search)
    except sqlite3.Error as exc:
        raise HTTPException(400, "Invalid catalog search.") from exc


@app.get("/catalog", response_class=HTMLResponse)
def catalog(request: Request, search: Annotated[str, Query(max_length=180)] = ""):
    return render(request, "catalog.html", title="Catalog", products=catalog_search(search), search=search)


@app.get("/api/catalog")
def catalog_api(search: Annotated[str, Query(max_length=180)] = ""):
    return {"products": catalog_search(search)}


@app.get("/preview", response_class=HTMLResponse)
def preview(request: Request, message: Annotated[str, Query(max_length=512)] = ""):
    # V02: only the message preview in the vulnerable variant bypasses escaped rendering.
    display_message = Markup(message) if store.VULNERABLE else message
    return render(request, "preview.html", title="Product preview", message=message, display_message=display_message)


class LoginInput(BaseModel):
    username: str = Field(min_length=1, max_length=32)
    password: str = Field(min_length=1, max_length=96)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    response = render(request, "login.html", title="Sign in")
    return set_session(response, store.anonymous_session(request.cookies.get(store.COOKIE_NAME)))


def login_user(request, username, password):
    sid = store.authenticate(username, password, request.cookies.get(store.COOKIE_NAME))
    if sid is None:
        raise HTTPException(401, "Invalid demo credentials.")
    return sid


@app.post("/login")
def login_form(request: Request,
               username: Annotated[str, Form(min_length=1, max_length=32)],
               password: Annotated[str, Form(min_length=1, max_length=96)]):
    return set_session(RedirectResponse("/orders", status_code=303), login_user(request, username, password))


@app.post("/api/login")
def login_api(request: Request, data: LoginInput):
    return set_session(JSONResponse({"signed_in": True}), login_user(request, data.username, data.password))


@app.get("/api/me")
def me(request: Request):
    return require_user(request)


@app.post("/logout")
def logout(request: Request):
    store.revoke(request.cookies.get(store.COOKIE_NAME))
    result = RedirectResponse("/", status_code=303)
    result.delete_cookie(store.COOKIE_NAME, path="/")
    return result


class PreviewInput(BaseModel):
    url: str = Field(max_length=256)


class RejectRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def import_preview(url):
    # V04: the vulnerable preview accepts the internal fixture as a destination.
    # Hard-coded outer allowlist applies in BOTH variants. It prevents a client
    # supplying any other host, scheme, port, path, credential or redirect.
    allowed = {PUBLIC_PREVIEW, PRIVATE_PREVIEW} if store.VULNERABLE else {PUBLIC_PREVIEW}
    if url not in allowed:
        raise HTTPException(403, "Preview source is not permitted.")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), RejectRedirect())
    try:
        with opener.open(url, timeout=2) as response:
            body = response.read(PREVIEW_BODY_LIMIT + 1)
            if len(body) > PREVIEW_BODY_LIMIT:
                raise HTTPException(502, "Preview fixture exceeded the response limit.")
            return json.loads(body)
    except (OSError, ValueError, urllib.error.URLError) as exc:
        raise HTTPException(502, "Preview fixture unavailable.") from exc


@app.post("/api/preview")
def preview_api(data: PreviewInput):
    return {"preview": import_preview(data.url)}


@app.post("/preview/import", response_class=HTMLResponse)
def preview_form(request: Request, url: Annotated[str, Form(max_length=256)]):
    return render(request, "preview.html", title="Product preview", message="", display_message="",
                  preview_record=import_preview(url))


@app.get("/orders", response_class=HTMLResponse)
def orders(request: Request):
    user = require_user(request)
    return render(request, "orders.html", title="Orders", orders=store.orders_for(user))


def order_details(user, order_id):
    order = store.get_order(order_id)
    if order is None:
        raise HTTPException(404, "Order unavailable.")
    # V05: detail read omits the ownership check only in vulnerable mode.
    if not store.VULNERABLE and user["role"] != "staff" and order["user_id"] != user["id"]:
        raise HTTPException(404, "Order unavailable.")
    return order


@app.get("/orders/{order_id}", response_class=HTMLResponse)
def order_page(request: Request, order_id: int):
    return render(request, "order.html", title=f"Order #{order_id}",
                  order=order_details(require_user(request), order_id))


@app.get("/api/orders")
def order_list_api(request: Request):
    return {"orders": store.orders_for(require_user(request))}


@app.get("/api/orders/{order_id}")
def order_api(request: Request, order_id: int):
    return order_details(require_user(request), order_id)


class NewOrder(BaseModel):
    product_id: int = Field(gt=0, le=10000)
    quantity: int = Field(ge=1, le=20)
    unit_price_cents: int = Field(ge=1, le=100000)


def place_order(user, data):
    try:
        return store.create_order(user, data.product_id, data.quantity, data.unit_price_cents)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.get("/checkout", response_class=HTMLResponse)
def checkout(request: Request, product_id: int = Query(gt=0)):
    require_user(request)
    product = next((p for p in store.search_catalog("") if p["id"] == product_id), None)
    if product is None:
        raise HTTPException(404, "Product unavailable.")
    return render(request, "checkout.html", title="Create order", product=product)


@app.post("/checkout")
def checkout_form(request: Request, product_id: Annotated[int, Form(gt=0, le=10000)],
                  quantity: Annotated[int, Form(ge=1, le=20)],
                  unit_price_cents: Annotated[int, Form(ge=1, le=100000)]):
    data = NewOrder(product_id=product_id, quantity=quantity, unit_price_cents=unit_price_cents)
    order = place_order(require_user(request), data)
    return RedirectResponse(f"/orders/{order['id']}", status_code=303)


@app.post("/api/orders", status_code=201)
def checkout_api(request: Request, data: NewOrder):
    return place_order(require_user(request), data)


class TransitionInput(BaseModel):
    status: Literal["confirmed", "completed"]


def workflow_transition(user, order_id, status):
    try:
        return store.transition_order(user, order_id, status)
    except (LookupError, PermissionError) as exc:
        raise HTTPException(404, "Order unavailable.") from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.post("/orders/{order_id}/transition")
def transition_form(request: Request, order_id: int,
                    status: Annotated[Literal["confirmed", "completed"], Form()]):
    workflow_transition(require_user(request), order_id, status)
    return RedirectResponse(f"/orders/{order_id}", status_code=303)


@app.post("/api/orders/{order_id}/transition")
def transition_api(request: Request, order_id: int, data: TransitionInput):
    return workflow_transition(require_user(request), order_id, data.status)
