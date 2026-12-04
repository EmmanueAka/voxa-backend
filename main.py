from pydoc import html

from dotenv import load_dotenv
from livekit.api import AccessToken, VideoGrants, LiveKitAPI, ParticipantPermission, UpdateParticipantRequest

load_dotenv()

import json
import os
import random
import re
import secrets
import string
from datetime import datetime, timedelta, timezone
from typing import Literal, Optional
from urllib.parse import quote
import httpx

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel
from sqlmodel import Session, select, SQLModel, Field

from models import ActivityLog, OtpSession, PrayerRoom, User, get_session, init_db, utc_now

app = FastAPI(title="Voxa Auth & Sanctuary API")

TERMII_API_KEY = os.getenv('TERMII_API_KEY')
TERMII_SENDER_ID = os.getenv('TERMII_SENDER_ID')

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

VOXA_WHATSAPP_NUMBER = "15558273396"
META_WEBHOOK_VERIFY_TOKEN = os.getenv(
    "META_WEBHOOK_VERIFY_TOKEN", "voxa_meta_verify_2026"
)


def is_expired(expires_at: datetime) -> bool:
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return utc_now() > expires_at


@app.on_event("startup")
def on_startup():
    init_db()


# --- Schemas ---
class RequestOtpBody(BaseModel):
    phone_number: str
    channel: Literal["sms", "whatsapp"] = "sms"


class VerifyOtpBody(BaseModel):
    phone_number: str
    code: str


class AudioTokenBody(BaseModel):
    participant_identity: str
    participant_name: str
    can_publish: bool = False

class RestoreSessionBody(BaseModel):
    phone_number: str
    auth_token: str

class GrantStageBody(BaseModel):
    participant_identity: str
    can_publish: bool = True

class UpdateProfileBody(BaseModel):
    phone_number: str
    display_name: str
    low_bandwidth: bool = True
    joined_circles: list[str] = []


class CreateRoomBody(BaseModel):
    title: str
    host_name: str
    host_phone: str
    topic: str = "Prayer & Devotion"
    circle: str = "Morning Prayer Circle"
    host_moderation: bool = True
    low_bandwidth: bool = True
    status: str = "live"
    schedule_label: Optional[str] = None


class PushTokenBody(BaseModel):
    phone_number: str
    expo_push_token: str

class JoinRequestBody(BaseModel):
    requester_phone: str
    requester_name: str

# --- Health Check ---
@app.get("/")
def health_check():
    return {"status": "online", "service": "Voxa Auth & Sanctuary API"}


# --- Step 1: Request SMS OTP or WhatsApp Verification ---
@app.post("/auth/request-otp")
def request_otp(body: RequestOtpBody, db: Session = Depends(get_session)):
    phone = body.phone_number.strip().replace(" ", "")
    six_digit_code = "".join(random.choices(string.digits, k=6))
    expires_at = utc_now() + timedelta(minutes=10)

    otp_record = db.get(OtpSession, phone)
    if otp_record:
        otp_record.code = six_digit_code
        otp_record.channel = body.channel
        otp_record.expires_at = expires_at
        otp_record.verified = False
    else:
        otp_record = OtpSession(
            phone_number=phone,
            code=six_digit_code,
            channel=body.channel,
            expires_at=expires_at,
            verified=False,
        )

    db.add(otp_record)
    db.commit()

    if body.channel == "whatsapp":
        wa_code = f"VOXA-{six_digit_code}"
        text = f"Verify my Voxa number: {wa_code}"
        wa_url = f"https://wa.me/{VOXA_WHATSAPP_NUMBER}?text={quote(text)}"
        print(f"[DEV WHATSAPP] {phone} -> {wa_code} | URL: {wa_url}")
        return {
            "phone_number": phone,
            "channel": "whatsapp",
            "whatsapp_url": wa_url,
            "whatsapp_code": wa_code,
            "expires_in_seconds": 600,
        }

    print(f"[DEV SMS] Sending OTP {six_digit_code} to {phone}")

    send_sms_otp(phone, six_digit_code)
    return {
        "phone_number": phone,
        "channel": "sms",
        "expires_in_seconds": 600,
    }


# --- Step 2A: Verify 6-Digit SMS Code ---
@app.post("/auth/verify-otp")
def verify_otp(body: VerifyOtpBody, db: Session = Depends(get_session)):
    phone = body.phone_number.strip().replace(" ", "")
    otp_record = db.get(OtpSession, phone)

    if not otp_record:
        raise HTTPException(status_code=404, detail="No active verification session")

    if is_expired(otp_record.expires_at):
        raise HTTPException(status_code=400, detail="Verification code expired")

    if otp_record.code != body.code.strip():
        raise HTTPException(status_code=400, detail="Incorrect 6-digit code")

    otp_record.verified = True
    token = secrets.token_urlsafe(32)

    user = db.exec(select(User).where(User.phone_number == phone)).first()
    if not user:
        user = User(phone_number=phone, auth_token=token)
    else:
        user.auth_token = token

    db.add(otp_record)
    db.add(user)
    db.commit()

    return {
        "verified": True,
        "auth_token": token,
        "display_name": user.display_name,
        "low_bandwidth": user.low_bandwidth,
        "joined_circles": json.loads(user.joined_circles or "[]"),
    }

# --- Step 2B: Meta WhatsApp Webhook Handshake & Incoming Verification ---
@app.get("/webhook/whatsapp")
def verify_meta_webhook(
        hub_mode: str = Query(None, alias="hub.mode"),
        hub_verify_token: str = Query(None, alias="hub.verify_token"),
        hub_challenge: str = Query(None, alias="hub.challenge"),
):
    if hub_mode == "subscribe" and hub_verify_token == META_WEBHOOK_VERIFY_TOKEN:
        return PlainTextResponse(content=hub_challenge, status_code=200)
    raise HTTPException(status_code=403, detail="Invalid Meta verify token")


@app.post("/webhook/whatsapp")
async def receive_whatsapp_message(
        request: Request, db: Session = Depends(get_session)
):
    payload = await request.json()

    try:
        entries = payload.get("entry", [])
        if not entries:
            return {"status": "ignored_empty_entry"}

        changes = entries[0].get("changes", [])
        if not changes:
            return {"status": "ignored_empty_changes"}

        value = changes[0].get("value", {})
        messages = value.get("messages", [])

        if not messages:
            return {"status": "ignored_non_message_event"}

        message = messages[0]
        sender_raw = message.get("from", "")
        message_text = message.get("text", {}).get("body", "")

        sender_phone = (
            f"+{sender_raw}" if not sender_raw.startswith("+") else sender_raw
        )
        otp_record = db.get(OtpSession, sender_phone)

        if not otp_record:
            return {"status": "no_pending_session"}

        if is_expired(otp_record.expires_at):
            return {"status": "expired"}

        if f"VOXA-{otp_record.code}" in message_text.upper():
            otp_record.verified = True
            token = secrets.token_urlsafe(32)

            user = db.exec(
                select(User).where(User.phone_number == sender_phone)
            ).first()
            if not user:
                user = User(phone_number=sender_phone, auth_token=token)
            else:
                user.auth_token = token

            db.add(otp_record)
            db.add(user)
            db.commit()
            return {"status": "verified", "phone_number": sender_phone}

        return {"status": "code_mismatch"}

    except Exception as e:
        print(f"[WHATSAPP WEBHOOK ERROR] {e}")
        return {"status": "error_handled"}


# --- Step 2C: Polling Endpoint for Expo App ---
@app.get("/auth/status/{phone_number}")
def check_auth_status(phone_number: str, db: Session = Depends(get_session)):
    phone = phone_number.strip().replace(" ", "")
    otp_record = db.get(OtpSession, phone)

    if not otp_record:
        raise HTTPException(status_code=404, detail="Session not found")

    if otp_record.verified:
        user = db.exec(select(User).where(User.phone_number == phone)).first()
        return {
            "verified": True,
            "auth_token": user.auth_token if user else None,
            "display_name": user.display_name if user else None,
            "low_bandwidth": user.low_bandwidth if user else True,
            "joined_circles": json.loads(user.joined_circles or "[]") if user else [],
        }

    return {"verified": False}


# --- Step 3: Save User Display Name, Bandwidth & Joined Circles ---
@app.post("/users/profile")
def update_profile(
        body: UpdateProfileBody,
        authorization: Optional[str] = Header(default=None),
        db: Session = Depends(get_session),
):
    phone = body.phone_number.strip().replace(" ", "")
    user = db.exec(select(User).where(User.phone_number == phone)).first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing authorization token")

    token = authorization.replace("Bearer ", "").strip()
    if user.auth_token != token:
        raise HTTPException(status_code=401, detail="Invalid authorization token")

    user.display_name = body.display_name.strip()
    user.low_bandwidth = body.low_bandwidth
    user.joined_circles = json.dumps(body.joined_circles)
    db.add(user)
    db.commit()
    db.refresh(user)

    return {
        "status": "updated",
        "phone_number": user.phone_number,
        "display_name": user.display_name,
        "low_bandwidth": user.low_bandwidth,
        "joined_circles": body.joined_circles,
    }


# --- Restore Session on App Reopen ---
@app.post("/auth/restore-session")
def restore_session(body: RestoreSessionBody, db: Session = Depends(get_session)):
    phone = body.phone_number.strip().replace(" ", "")
    user = db.exec(select(User).where(User.phone_number == phone)).first()

    if not user or not user.auth_token or user.auth_token != body.auth_token.strip():
        raise HTTPException(status_code=401, detail="Invalid or expired session")

    return {
        "authenticated": True,
        "phone_number": user.phone_number,
        "display_name": user.display_name,
        "low_bandwidth": user.low_bandwidth,
        "joined_circles": json.loads(user.joined_circles or "[]"),
    }
# --- Live Prayer Rooms Switchboard ---
@app.get("/rooms")
def list_rooms(db: Session = Depends(get_session)):
    rooms = db.exec(
        select(PrayerRoom)
        .where(PrayerRoom.status != "ended")
        .order_by(PrayerRoom.created_at.desc())
    ).all()
    return [
        {
            "id": r.id,
            "title": r.title,
            "host": r.host_name,
            "hostPhone": r.host_phone,
            "topic": r.topic,
            "circle": r.circle,
            "status": r.status,
            "listeners": r.listeners,
            "scheduleLabel": r.schedule_label,
            "featured": idx == 0 and r.status == "live",
        }
        for idx, r in enumerate(rooms)
    ]


@app.post("/rooms/create")
def create_room(body: CreateRoomBody, db: Session = Depends(get_session)):
    slug = re.sub(r"[^a-z0-9]+", "-", body.title.lower()).strip("-")
    slug = slug or "prayer-room"
    room_id = f"{slug}-{secrets.token_hex(3)}"

    room_status = "scheduled" if body.status == "scheduled" else "live"

    room = PrayerRoom(
        id=room_id,
        title=body.title.strip(),
        host_name=body.host_name.strip(),
        host_phone=body.host_phone.strip(),
        topic=f"{body.topic} • {'Moderated Stage' if body.host_moderation else 'Open Mic'}",
        circle=body.circle,
        status=room_status,
        listeners=1 if room_status == "live" else 0,
        host_moderation=body.host_moderation,
        low_bandwidth=body.low_bandwidth,
        schedule_label=body.schedule_label,
    )
    db.add(
        ActivityLog(
            room_id=room.id,
            room_title=room.title,
            circle=room.circle,
            actor_phone=body.host_phone.strip(),
            actor_name=body.host_name.strip(),
            action="created_room",
        )
    )
    db.add(room)
    db.commit()
    db.refresh(room)

    all_users = db.exec(select(User)).all()
    target_tokens = [
        u.expo_push_token
        for u in all_users
        if u.expo_push_token
        and u.phone_number != body.host_phone.strip()
           and (
            body.circle in json.loads(u._circles or "[]")
            or len(json.loads(u.joined_circles or "[]")) == 0
           )
    ]

    send_expo_push(
        target_tokens,
        title=(
            f"📅 Scheduled: {room.title}"
            if room_status == "scheduled"
            else f"🎙️ Live Now: {room.title}"
        ),
        body=(
            f"{room.host_name} scheduled a prayer watch ({room.schedule_label or 'Upcoming'})."
            if room_status == "scheduled"
            else f"{room.host_name} started a live room in {room.circle}."
        ),

        data={
            "type": "ROOM_CREATED",
            "roomId": room.id,
            "title": room.title,
            "host": room.host_name,
            "hostPhone": room.host_phone,
            "circle": room.circle,
            "status": room.status,
        }
    )

    return {
        "id": room.id,
        "title": room.title,
        "host": room.host_name,
        "hostPhone": room.host_phone,
        "topic": room.topic,
        "circle": room.circle,
        "status": room.status,
        "listeners": room.listeners,
        "scheduleLabel": room.schedule_label,
        "featured": room.status == "live",
    }


class JoinRoomBody(BaseModel):
    participant_phone: Optional[str] = None
    participant_name: Optional[str] = None

@app.post("/rooms/{room_id}/join")
def join_room(room_id: str, body: Optional[JoinRoomBody] = None, db: Session = Depends(get_session)):
    room = db.get(PrayerRoom, room_id)
    if not room:
        raise HTTPException(status_code=404, detail="Room not found")
    room.listeners += 1
    db.add(room)

    if body and body.participant_phone:
        db.add(
            ActivityLog(
                room_id=room.id,
                room_title=room.title,
                circle=room.circle,
                actor_phone=body.participant_phone.strip(),
                actor_name=(body.participant_name or "Member").strip(),
                action="joined_room",
            )
        )
    db.commit()
    return {"id": room.id, "listeners": room.listeners}

@app.post("/rooms/{room_id}/grant-stage")
async def grant_stage_permission(room_id: str, body: GrantStageBody):
    api_key = os.getenv("LIVEKIT_API_KEY")
    api_secret = os.getenv("LIVEKIT_API_SECRET")
    livekit_url = os.getenv("LIVEKIT_URL")

    if not api_key or not api_secret or not livekit_url:
        raise HTTPException(status_code=500, detail="LiveKit server credentials missing")

    lkapi = LiveKitAPI(url=livekit_url, api_key=api_key, api_secret=api_secret)
    try:
        await lkapi.room.update_participant(
            UpdateParticipantRequest(
                room=room_id,
                identity=body.participant_identity,
                permission=ParticipantPermission(
                    can_publish=body.can_publish,
                    can_subscribe=True,
                    can_publish_data=True,
                ),
            )
        )
        return {"status": "granted", "identity": body.participant_identity}
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Failed to update stage permission: {e}")
    finally:
        await lkapi.aclose()

@app.get("/rooms/history")
def get_room_history(
        phone: Optional[str] = None,
        circle: Optional[str] = None,
        limit: int = 30,
        db: Session = Depends(get_session),
):
    query = select(PrayerRoom).where(PrayerRoom.status == "ended")
    if circle:
        query = query.where(PrayerRoom.circle == circle)
    if phone:
        query = query.where(PrayerRoom.host_phone == phone.strip())
    rooms = db.exec(query.order_by(PrayerRoom.created_at.desc()).limit(limit)).all()
    return [
        {
            "id": r.id,
            "title": r.title,
            "host": r.host_name,
            "hostPhone": r.host_phone,
            "topic": r.topic,
            "circle": r.circle,
            "status": r.status,
            "listeners": r.listeners,
            "createdAt": r.created_at.isoformat(),
        }
        for r in rooms
    ]
@app.get("/rooms/search")
def search_rooms(q: str = Query(default=""), db: Session = Depends(get_session)):
    rooms = db.exec(
        select(PrayerRoom)
        .where(PrayerRoom.status != "ended")
        .order_by(PrayerRoom.created_at.desc())
    ).all()

    needle = q.strip().lower()
    if needle:
        rooms = [
            r
            for r in rooms
            if needle in r.title.lower()
               or needle in r.host_name.lower()
               or needle in r.circle.lower()
               or needle in r.topic.lower()
        ]

    return [
        {
            "id": r.id,
            "title": r.title,
            "host": r.host_name,
            "hostPhone": r.host_phone,
            "topic": r.topic,
            "circle": r.circle,
            "status": r.status,
            "listeners": r.listeners,
            "scheduleLabel": r.schedule_label,
        }
        for r in rooms
    ]

@app.get("/rooms/{room_id}")
def get_room_status(room_id: str, db: Session = Depends(get_session)):
    room = db.get(PrayerRoom, room_id)
    if not room:
        raise HTTPException(status_code=404, detail="Room not found")
    return {"id": room.id, "status": room.status, "listeners": room.listeners}


@app.post("/rooms/{room_id}/end")
def end_room(room_id: str, db: Session = Depends(get_session)):
    room = db.get(PrayerRoom, room_id)
    if not room:
        raise HTTPException(status_code=404, detail="Room not found")
    room.status = "ended"
    db.add(room)
    db.commit()
    return {"id": room.id, "status": "ended"}

@app.post("/rooms/{room_id}/token")
def generate_livekit_token(room_id: str, body: AudioTokenBody):
    api_key = os.getenv("LIVEKIT_API_KEY")
    api_secret = os.getenv("LIVEKIT_API_SECRET")
    livekit_url = os.getenv("LIVEKIT_URL")

    if not api_key or not api_secret or not livekit_url:
        raise HTTPException(
            status_code=500,
            detail="LIVEKIT_URL, LIVEKIT_API_KEY, and LIVEKIT_API_SECRET must be set on the server",
        )

    token = (
        AccessToken(api_key, api_secret)
        .with_identity(body.participant_identity)
        .with_name(body.participant_name)
        .with_grants(
            VideoGrants(
                room_join=True,
                room=room_id,
                can_publish=body.can_publish,
                can_subscribe=True,
                can_publish_data=True,
            )
        )
    )

    return {
        "token": token.to_jwt(),
        "url": livekit_url,
    }


@app.post("/rooms/{room_id}/request-join")
def request_to_join_room(
        room_id: str, body: JoinRequestBody, db: Session = Depends(get_session)
):
    room = db.get(PrayerRoom, room_id)
    if not room or room.status == "ended":
        raise HTTPException(status_code=404, detail="Room not found or already ended")

    db.add(
        ActivityLog(
            room_id=room.id,
            room_title=room.title,
            circle=room.circle,
            actor_phone=body.requester_phone.strip(),
            actor_name=body.requester_name.strip(),
            action="requested_join",
        )
    )
    db.commit()

    host_user = db.exec(
        select(User).where(User.phone_number == room.host_phone)
    ).first()
    if host_user and host_user.expo_push_token:
        send_expo_push(
            [host_user.expo_push_token],
            title=f"🙏 Join Request: {room.title}",
            body=f"{body.requester_name} applied to join your prayer room.",
            data={
                "type": "JOIN_REQUEST",
                "roomId": room.id,
                "title": room.title,
                "host": room.host_name,
                "hostPhone": room.host_phone,
                "circle": room.circle,
            },
        )

    return {"status": "requested", "room_id": room.id}


@app.post("/rooms/{room_id}/go-live")
def start_scheduled_room(room_id: str, db: Session = Depends(get_session)):
    room = db.get(PrayerRoom, room_id)
    if not room:
        raise HTTPException(status_code=404, detail="Room not found")
    room.status = "live"
    room.listeners = max(room.listeners, 1)
    db.add(room)
    db.commit()
    return {"id": room.id, "status": "live"}

def send_sms_otp(phone_number: str, code: str) -> None:
    if not TERMII_API_KEY:
        print(f"[DEV SMS - NO KEY ] OTP {code} -> {phone_number}")
        return

    clean_to = phone_number.lstrip("+")
    payload = {
        "to": clean_to,
        "from": TERMII_SENDER_ID,
        "sms": f"Your Voxa verification code is {code}. It expires in 10 minutes",
        "type": "plain",
        "channel": "dnd",
        "api_key": TERMII_API_KEY,
    }

    response = httpx.post(
        "https://api.ng.termii.com/api/sms/send",
        json=payload,
        timeout=15.0,
    )
    print(f"[TERMII RESPONSE] {response.status_code} | {response.text}")
    if response.status_code != 200:
        print(f"[TERMII ERROR] {response.status_code}: {response.text}")
        raise HTTPException(status_code=502, detail="Failed to send OTP")


@app.get("/activity/{phone_number}")
def get_user_activity(phone_number: str, db: Session = Depends(get_session)):
    clean_phone = phone_number.strip().replace(" ", "")
    logs = db.exec(
        select(ActivityLog)
        .where(ActivityLog.actor_phone == clean_phone)
        .order_by(ActivityLog.created_at.desc())
        .limit(50)
    ).all()
    return logs



@app.get("/join/{slug}", response_class=HTMLResponse)
async def join_room_redirect(slug: str):
    safe_slug = html.escape(slug)
    deep_link = f"prayroom://join/{safe_slug}"
    return f"""
    <!DOCTYPE html>
    <html>
      <head>
        <meta charset="utf-8" />
        <title>Opening Voxa...</title>
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta http-equiv="refresh" content="0;url={deep_link}" />
        <script>
          window.location.href = "{deep_link}";
        </script>
      </head>
      <body style="font-family: sans-serif; text-align: center; padding-top: 60px; background: #070c14; color: white;">
        <h2>Opening Voxa Prayer Room...</h2>
        <p style="color: #bdc7de;">If the app doesn't open automatically, tap below:</p>
        <a href="{deep_link}" style="display: inline-block; margin-top: 16px; padding: 14px 28px; background: #f46b5b; color: white; text-decoration: none; border-radius: 999px; font-weight: bold;">
          Drop Into Room
        </a>
      </body>
    </html>
    """
def send_expo_push(tokens: list[str], title: str, body: str, data: dict = {}):
    valid_tokens = list(
        {t for t in tokens if t and t.startswith("ExponentPushToken")}
    )
    if not valid_tokens:
        return
    messages = [
        {
            "to": token,
            "sound": "default",
            "title": title,
            "body": body,
            "data": data,
            "channelId": "prayer-rooms",
        }
        for token in valid_tokens
    ]
    try:
        httpx.post(
            "https://exp.host",
            json=messages,
            headers={"Content-Type": "application/json"},
            timeout=10.0
        )
    except Exception as e:
        print(f"[PUSH ERROR] {e}")

@app.post("/users/push-token")
def save_push_token(
        body: PushTokenBody,
        authorization: Optional[str] = Header(default=None),
        db: Session = Depends(get_session),
):
    phone = body.phone_number.strip().replace(" ", "")
    user = db.exec(select(User).where(User.phone_number == phone)).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user.expo_push_token = body.expo_push_token.strip()
    db.add(user)
    db.commit()
    return {"status": "saved"}

# --- Legal & Meta Compliance Pages ---
@app.get("/privacy-policy", response_class=HTMLResponse)
def privacy_policy():
    return """
    <html>
      <head><title>Voxa Privacy Policy</title></head>
      <body style="font-family: sans-serif; max-width: 720px; margin: 40px auto; padding: 0 20px; line-height: 1.6; color: #121e1c;">
        <h1>Privacy Policy for Voxa</h1>
        <p><strong>Effective Date:</strong> November 30, 2026</p>
        <p>Voxa ("we," "our," or "us") collects your phone number, display name, and authentication tokens solely to verify your identity via SMS or WhatsApp Cloud API and maintain your user session.</p>
        <h3>How We Use & Protect Data</h3>
        <ul>
          <li><strong>Authentication:</strong> Your phone number and incoming WhatsApp verification code are used strictly to confirm account ownership.</li>
          <li><strong>No Third-Party Selling:</strong> We never sell, rent, or trade your personal information. Data is processed via Meta Platforms, Inc. (WhatsApp Cloud API) solely for verification delivery.</li>
          <li><strong>Retention:</strong> One-time verification codes expire automatically after 10 minutes.</li>
        </ul>
        <p>For privacy inquiries, contact <strong>support@voxaconnect.app</strong> (Lagos, Nigeria).</p>
      </body>
    </html>
    """


@app.get("/terms-of-service", response_class=HTMLResponse)
def terms_of_service():
    return """
    <html>
      <head><title>Voxa Terms of Service</title></head>
      <body style="font-family: sans-serif; max-width: 720px; margin: 40px auto; padding: 0 20px; line-height: 1.6; color: #121e1c;">
        <h1>Terms of Service for Voxa</h1>
        <p><strong>Effective Date:</strong> November 30, 2026</p>
        <p>By creating an account or using the Voxa mobile application, you agree to these Terms of Service:</p>
        <ul>
          <li><strong>Account Ownership:</strong> You must register using a valid mobile phone number that you own and control.</li>
          <li><strong>Acceptable Use:</strong> You agree not to misuse Voxa's SMS or WhatsApp verification services, automate spam requests, or attempt unauthorized access to other accounts.</li>
          <li><strong>Service Availability:</strong> Voxa is provided on an "as-is" basis and may update features or security requirements at any time.</li>
        </ul>
        <p>Questions regarding these terms may be sent to <strong>support@voxaconnect.app</strong>.</p>
      </body>
    </html>
    """


@app.get("/data-deletion", response_class=HTMLResponse)
def data_deletion():
    return """
    <html>
      <head><title>Voxa User Data Deletion Instructions</title></head>
      <body style="font-family: sans-serif; max-width: 720px; margin: 40px auto; padding: 0 20px; line-height: 1.6; color: #121e1c;">
        <h1>User Data Deletion Instructions</h1>
        <p><strong>Effective Date:</strong> November 30, 2026</p>
        <p>If you wish to delete your Voxa account and all associated data (including your phone number, display name, and verification history), follow either method below:</p>
        <ol>
          <li><strong>Email Request:</strong> Send an email to <strong>support@voxaconnect.app</strong> with the subject line <em>"Delete My Voxa Account"</em> and include your registered phone number in international format (e.g., +234...).</li>
          <li><strong>In-App Sign Out & Removal:</strong> Open the Voxa app, navigate to Account Settings, and select <strong>Delete Account</strong>.</li>
        </ol>
        <p>All associated database records are permanently erased within <strong>48 hours</strong> of receiving a verified deletion request.</p>
      </body>
    </html>
    """
