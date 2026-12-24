
import os
import json
import hmac
import hashlib
import time
from urllib.parse import parse_qsl

from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from supabase import create_client

# Configuration
BOT_TOKEN = os.environ["BOT_TOKEN"]
SUPABASE_URL = os.environ["SUPABASE_URL"]
SUPABASE_KEY = os.environ["SUPABASE_SERVICE_ROLE_KEY"]

supabase = create_client(SUPABASE_URL, SUPABASE_KEY)

app = FastAPI(title="StudyVerse API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://medlibrary.github.io"
    ],
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "X-Telegram-Init-Data"],
)


# Verify Telegram Mini App identity
def verify_telegram(init_data):
    try:
        values = dict(parse_qsl(init_data, keep_blank_values=True))
        received_hash = values.pop("hash")

        data_check = "\n".join(
            f"{key}={value}"
            for key, value in sorted(values.items())
        )

        secret = hmac.new(
            b"WebAppData",
            BOT_TOKEN.encode(),
            hashlib.sha256
        ).digest()

        calculated_hash = hmac.new(
            secret,
            data_check.encode(),
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(
            calculated_hash, received_hash
        ):
            raise ValueError("Invalid signature")

        auth_date = int(values["auth_date"])

        if time.time() - auth_date > 86400 or auth_date > time.time() + 60:
            raise ValueError("Expired authentication")

        user = json.loads(values["user"])
        return int(user["id"])

    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Telegram authentication failed"
        )


def get_user(init_data):
    if not init_data:
        raise HTTPException(401, "Telegram login required")
    return verify_telegram(init_data)


# Request models
class ScheduleInput(BaseModel):
    task: str
    study_time: str


class ReminderInput(BaseModel):
    task: str
    repeat_type: str
    reminder_time: str
    weekday: str | None = None
    monthday: int | None = None


class ChecklistInput(BaseModel):
    task: str


class CompleteInput(BaseModel):
    completed: bool


@app.get("/")
def home():
    return {"message": "StudyVerse API is running"}


@app.get("/health")
def health():
    return {"status": "healthy"}


# STUDY SCHEDULE
@app.get("/api/schedules")
def get_schedules(
    x_telegram_init_data: str = Header(None)
):
    uid = get_user(x_telegram_init_data)
    result = (
        supabase.table("schedules")
        .select("*")
        .eq("telegram_id", uid)
        .order("id")
        .execute()
    )
    return result.data


@app.post("/api/schedules")
def add_schedule(
    item: ScheduleInput,
    x_telegram_init_data: str = Header(None)
):
    uid = get_user(x_telegram_init_data)

    result = supabase.table("schedules").insert({
        "telegram_id": uid,
        "task": item.task.strip(),
        "study_time": item.study_time
    }).execute()

    return result.data


@app.patch("/api/schedules/{item_id}")
def update_schedule(
    item_id: int,
    item: CompleteInput,
    x_telegram_init_data: str = Header(None)
):
    uid = get_user(x_telegram_init_data)

    return supabase.table("schedules").update({
        "completed": item.completed
    }).eq("id", item_id).eq(
        "telegram_id", uid
    ).execute().data


@app.delete("/api/schedules/{item_id}")
def delete_schedule(
    item_id: int,
    x_telegram_init_data: str = Header(None)
):
    uid = get_user(x_telegram_init_data)

    return supabase.table("schedules").delete().eq(
        "id", item_id
    ).eq("telegram_id", uid).execute().data


# REMINDERS
@app.get("/api/reminders")
def get_reminders(
    x_telegram_init_data: str = Header(None)
):
    uid = get_user(x_telegram_init_data)

    return supabase.table("reminders").select(
        "*"
    ).eq("telegram_id", uid).order("id").execute().data


@app.post("/api/reminders")
def add_reminder(
    item: ReminderInput,
    x_telegram_init_data: str = Header(None)
):
    uid = get_user(x_telegram_init_data)

    if item.repeat_type not in ("daily", "weekly", "monthly"):
        raise HTTPException(400, "Invalid repeat type")

    if item.repeat_type == "weekly" and not item.weekday:
        raise HTTPException(400, "Choose a weekday")

    if item.repeat_type == "monthly" and (
        item.monthday is None or not 1 <= item.monthday <= 31
    ):
        raise HTTPException(400, "Choose a valid date")

    return supabase.table("reminders").insert({
        "telegram_id": uid,
        "task": item.task.strip(),
        "repeat_type": item.repeat_type,
        "reminder_time": item.reminder_time,
        "weekday": item.weekday,
        "monthday": item.monthday
    }).execute().data


@app.patch("/api/reminders/{item_id}")
def update_reminder(
    item_id: int,
    item: CompleteInput,
    x_telegram_init_data: str = Header(None)
):
    uid = get_user(x_telegram_init_data)

    return supabase.table("reminders").update({
        "active": item.completed
    }).eq("id", item_id).eq(
        "telegram_id", uid
    ).execute().data


@app.delete("/api/reminders/{item_id}")
def delete_reminder(
    item_id: int,
    x_telegram_init_data: str = Header(None)
):
    uid = get_user(x_telegram_init_data)

    return supabase.table("reminders").delete().eq(
        "id", item_id
    ).eq("telegram_id", uid).execute().data


# CHECKLIST
@app.get("/api/checklist")
def get_checklist(
    x_telegram_init_data: str = Header(None)
):
    uid = get_user(x_telegram_init_data)

    return supabase.table("checklist").select(
        "*"
    ).eq("telegram_id", uid).order("id").execute().data


@app.post("/api/checklist")
def add_checklist(
    item: ChecklistInput,
    x_telegram_init_data: str = Header(None)
):
    uid = get_user(x_telegram_init_data)

    return supabase.table("checklist").insert({
        "telegram_id": uid,
        "task": item.task.strip()
    }).execute().data


@app.patch("/api/checklist/{item_id}")
def update_checklist(
    item_id: int,
    item: CompleteInput,
    x_telegram_init_data: str = Header(None)
):
    uid = get_user(x_telegram_init_data)

    return supabase.table("checklist").update({
        "completed": item.completed
    }).eq("id", item_id).eq(
        "telegram_id", uid
    ).execute().data


@app.delete("/api/checklist/{item_id}")
def delete_checklist(
    item_id: int,
    x_telegram_init_data: str = Header(None)
):
    uid = get_user(x_telegram_init_data)

    return supabase.table("checklist").delete().eq(
        "id", item_id
    ).eq("telegram_id", uid).execute().data
