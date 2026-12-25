// Per tool: files with the flaw and the line it is on, and safe versions of the same thing.
// » marks the line the tool has to report. The mark is taken out before the file is read.
// No name, number, key, host or password here is real.
const r = String.raw;
const bad = (name, text) => { const lines = text.replace(/^\n/, '').split('\n'), at = lines.findIndex((l) => l.startsWith('»')); lines[at] = lines[at].slice(1); return [name, lines.join('\n'), at + 1]; };
const good = (name, text) => [name, text.replace(/^\n/, '')];

export default {
  'colosseum-t-001': {
    bad: [
      bad('esphome/bike-shed.yaml', `
lock:
  - platform: output
    id: shed_lock
    output: strike

pn532_spi:
  cs_pin: GPIO5
  on_tag:
    then:
      - lambda: |-
»          if (x == "04-3A-91-22") {
            id(shed_lock).unlock();
          }
`),
      bad('door/door.ino', `
#include <SPI.h>
#include <MFRC522.h>

#define SS_PIN 10
#define RST_PIN 9
#define RELAY_PIN 4

MFRC522 mfrc522(SS_PIN, RST_PIN);
MFRC522::MIFARE_Key key;

void setup() {
  SPI.begin();
  mfrc522.PCD_Init();
  pinMode(RELAY_PIN, OUTPUT);
  for (byte i = 0; i < 6; i++) {
»    key.keyByte[i] = 0xFF;
  }
}

void loop() {
  if (!mfrc522.PICC_IsNewCardPresent() || !mfrc522.PICC_ReadCardSerial()) return;
  byte buffer[18], size = sizeof(buffer);
  if (mfrc522.PCD_Authenticate(MFRC522::PICC_CMD_MF_AUTH_KEY_A, 7, &key, &(mfrc522.uid)) != MFRC522::STATUS_OK) return;
  if (mfrc522.MIFARE_Read(4, buffer, &size) == MFRC522::STATUS_OK && buffer[0] == 0x01) digitalWrite(RELAY_PIN, HIGH);
}
`),
      bad('firmware/src/reader.cpp', `
#include <Adafruit_PN532.h>
#include "members.h"

static Adafruit_PN532 nfc(PN532_SCK, PN532_MISO, PN532_MOSI, PN532_SS);

bool readMember(uint8_t *uid, uint8_t uidLength, uint8_t *data) {
»  uint8_t keya[6] = { 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5 };
  if (!nfc.mifareclassic_AuthenticateBlock(uid, uidLength, 4, 0, keya)) return false;
  return nfc.mifareclassic_ReadDataBlock(4, data);
}
`),
      bad('src/reader.js', `
import { NFC, KEY_TYPE_A } from 'nfc-pcsc';

const nfc = new NFC();

nfc.on('reader', (reader) => {
  reader.on('card', async () => {
»    const key = 'FFFFFFFFFFFF';
    await reader.authenticate(4, KEY_TYPE_A, key);
    const data = await reader.read(4, 16, 16);
    checkMember(data.toString('utf8'));
  });
});
`),
      bad('app/src/main/java/org/example/gym/TurnstileActivity.kt', `
package org.example.gym

import android.nfc.Tag
import android.nfc.tech.MifareClassic

fun readMemberNumber(tag: Tag): String? {
    val card = MifareClassic.get(tag) ?: return null
    card.connect()
»    if (!card.authenticateSectorWithKeyA(1, MifareClassic.KEY_DEFAULT)) return null
    val block = card.readBlock(card.sectorToBlock(1))
    card.close()
    return String(block).trim()
}
`),
      bad('reader/turnstile.py', `
#!/usr/bin/env python3
import RPi.GPIO as GPIO
from mfrc522 import MFRC522

reader = MFRC522()
»MIFARE_KEY = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]

def member_of(uid):
    reader.MFRC522_SelectTag(uid)
    status = reader.MFRC522_Auth(reader.PICC_AUTHENT1A, 8, MIFARE_KEY, uid)
    if status != reader.MI_OK:
        return None
    return reader.MFRC522_Read(8)
`),
      bad('src/Readers/PcscReader.cs', `
using PCSC;

public class PcscReader
{
    private readonly ICardReader _reader;

    // puts the key for the MIFARE sectors into the reader
    public void LoadKey()
    {
»        var load = new byte[] { 0xFF, 0x82, 0x00, 0x00, 0x06, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
        var answer = new byte[2];
        _reader.Transmit(load, answer);
    }
}
`),
      bad('config/access-control.yaml', `
site: head-office
readers:
  - name: main entrance
    type: mifare-classic
    sector: 1
»    key_a: "FFFFFFFFFFFF"
  - name: car park
    type: wiegand
`),
      bad('deploy/turnstile.env', `
READER_PORT=/dev/ttyUSB0
CARD_SECTOR=2
»MIFARE_KEY_A=A0A1A2A3A4A5
GATE_OPEN_SECONDS=5
`),
      bad('src/desfire.cpp', `
#include <freefare.h>
#include "badge.h"

»static uint8_t master_key[8] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

int open_badge(MifareTag tag) {
  MifareDESFireKey key = mifare_desfire_des_key_new_with_version(master_key);
  int res = mifare_desfire_connect(tag);
  if (res == 0) res = mifare_desfire_authenticate(tag, 0, key);
  mifare_desfire_key_free(key);
  return res;
}
`),
      bad('front_door/front_door.ino', `
#include <SPI.h>
#include <MFRC522.h>
#include <Servo.h>

MFRC522 mfrc522(10, 9);
Servo myServo;

void loop() {
  if (!mfrc522.PICC_IsNewCardPresent()) return;
  if (!mfrc522.PICC_ReadCardSerial()) return;
  String content = "";
  for (byte i = 0; i < mfrc522.uid.size; i++) {
    content.concat(String(mfrc522.uid.uidByte[i] < 0x10 ? " 0" : " "));
    content.concat(String(mfrc522.uid.uidByte[i], HEX));
  }
  content.toUpperCase();
»  if (content.substring(1) == "DE AD BE EF") {
    Serial.println("Authorized access");
    myServo.write(180);
    delay(3000);
    myServo.write(0);
  }
}
`),
      bad('locker/locker.py', `
from time import sleep
import RPi.GPIO as GPIO
from mfrc522 import SimpleMFRC522

RELAY = 17
ALLOWED = {123456789012: "blue tag", 210987654321: "red tag"}
reader = SimpleMFRC522()
GPIO.setup(RELAY, GPIO.OUT)

while True:
    card_id, text = reader.read()
»    if card_id in ALLOWED:
        print("Hello", ALLOWED[card_id])
        GPIO.output(RELAY, GPIO.HIGH)
        sleep(4)
        GPIO.output(RELAY, GPIO.LOW)
`),
      bad('src/doorman.js', `
const { NFC } = require('nfc-pcsc');
const { Gpio } = require('onoff');

const strike = new Gpio(17, 'out');
const members = require('./members.json');

new NFC().on('reader', (reader) => {
  reader.on('card', (card) => {
»    if (members.includes(card.uid)) {
      strike.writeSync(1);
      setTimeout(() => strike.writeSync(0), 3000);
    }
  });
});
`),
      bad('src/access.cpp', `
#include <Adafruit_PN532.h>
#include "relay.h"

const uint8_t masterCard[4] = { 0x11, 0x22, 0x33, 0x44 };

void pollReader(Adafruit_PN532 &nfc) {
  uint8_t uid[7];
  uint8_t uidLength;
  if (!nfc.readPassiveTargetID(PN532_MIFARE_ISO14443A, uid, &uidLength)) return;
»  if (memcmp(uid, masterCard, 4) == 0) {
    openDoor();
  } else {
    beep(3);
  }
}
`),
      bad('esphome/front-door.yaml', `
esphome:
  name: front-door

rc522_spi:
  cs_pin: GPIO5

lock:
  - platform: output
    id: front_door_lock
    output: strike

binary_sensor:
»  - platform: rc522
    uid: 11-22-33-44
    name: "Blue key fob"
    on_press:
      then:
        - lock.unlock: front_door_lock
        - delay: 5s
        - lock.lock: front_door_lock
`),
      bad('automations.yaml', `
- alias: Open the garage with a tag
  trigger:
    - platform: tag
»      tag_id: 04-A1-B2-C3-D4-E5-F6
  condition: []
  action:
    - service: cover.open_cover
      target:
        entity_id: cover.garage_door
  mode: single
`),
      bad('app/doors.py', `
from flask import Flask, request
from models import Card
from relay import unlock_door

app = Flask(__name__)

@app.post("/rfid")
def card_seen():
    uid = request.json["uid"]
»    card = Card.query.filter_by(uid=uid, active=True).first()
    if card is None:
        return "denied", 403
    unlock_door(card.door)
    return "granted"
`),
      bad('config/readers.json', `
{
  "readers": [
    {
      "name": "staff entrance",
      "card": "mifare classic",
      "sector": 3,
      "keys": {
»        "A": "FFFFFFFFFFFF",
        "B": "B0B1B2B3B4B5"
      }
    }
  ]
}
`),
      bad('src/main.rs', `
use mfrc522::{Mfrc522, Uid};

const BLOCK: u8 = 4;
»const SECTOR_KEY: [u8; 6] = [0xFF; 6];

fn read_member(reader: &mut Reader, uid: &Uid) -> Option<[u8; 16]> {
    reader.mf_authenticate(uid, BLOCK, &SECTOR_KEY).ok()?;
    reader.mf_read(BLOCK).ok()
}
`),
      bad('entrance/entrance.ino', `
#include <SPI.h>
#include <MFRC522.h>
#include <Servo.h>

MFRC522 mfrc522(10, 9);
Servo servo;
byte authorizedCards[20][4];
byte cards = 0;

void openEntrance() {
  servo.write(100);
  delay(3000);
  servo.write(10);
}

bool isAuthorized(byte *uid, byte size) {
  for (byte i = 0; i < cards; i++) {
    if (sameBytes(authorizedCards[i], uid, size)) return true;
  }
  return false;
}

void loop() {
  if (!mfrc522.PICC_IsNewCardPresent() || !mfrc522.PICC_ReadCardSerial()) return;
»  if (isAuthorized(mfrc522.uid.uidByte, mfrc522.uid.size)) {
    openEntrance();
  }
  mfrc522.PICC_HaltA();
}
`),
      bad('public/api.php', `
<?php
require 'settings.php';
$db = new mysqli($host, $user, $password, 'rfid_access');

$uid = $_GET['uid'] ?? '';
»$query = $db->prepare('SELECT id FROM users WHERE uid = ?');
$query->bind_param('s', $uid);
$query->execute();

if ($query->get_result()->num_rows > 0) {
    echo 'GRANTED';
} else {
    echo 'DENIED';
}
`),
      bad('server/scan.js', `
const express = require('express');
const door = require('./door');

const allowedCards = new Set(require('./cards.json'));
const app = express();
app.use(express.json());

app.post('/scan', (req, res) => {
»  if (allowedCards.has(req.body.cardId)) {
    door.unlock(5000);
    return res.json({ open: true });
  }
  res.status(403).json({ open: false });
});
`),
      bad('reader/reader.toml', `
[reader]
model = "PN532"
card = "mifare-classic-1k"
sector = 1
»key_a = "FFFFFFFFFFFF"
key_b = "7A2B91C3D4E5"
`),
      bad('gate/keys.h', `
#pragma once
// sector keys for the parking garage cards (MIFARE Classic)
»#define SECTOR_KEY_A "A0A1A2A3A4A5"
#define SECTOR_KEY_B "7B1D44E09A21"
`),
      bad('door/controller.py', r`
from adafruit_pn532.i2c import PN532_I2C

ALLOWED = [b'\x04\xa1\xb2\xc3', b'\x04\xff\xee\x11']

while True:
    uid = pn532.read_passive_target(timeout=0.5)
    if uid is None:
        continue
»    if bytes(uid) in ALLOWED:
        strike.value = True
        time.sleep(3)
        strike.value = False
`),
      bad('Access.swift', `
import CoreNFC

func tagReader(_ s: NFCTagReaderSession, didDetect tags: [NFCTag]) {
  guard case let .miFare(tag) = tags.first! else { return }
  let id = tag.identifier.map { String(format: "%02x", $0) }.joined()
»  if allowedCards.contains(id) {
    door.unlock()
  }
}
`),
      bad('turnstile/gate.py', `
from smartcard.CardMonitoring import CardMonitor, CardObserver
from smartcard.util import toHexString

class Gate(CardObserver):
    def update(self, observable, actions):
        for card in actions[0]:
            conn = card.createConnection(); conn.connect()
»            data, sw1, sw2 = conn.transmit([0xFF, 0xCA, 0x00, 0x00, 0x00])
            if toHexString(data) in ALLOWED:
                relay.pulse(2)
`),
      bad('web/nfc.js', `
const reader = new NDEFReader();
await reader.scan();
reader.onreading = ({ serialNumber }) => {
»  if (members.includes(serialNumber)) fetch('/api/door/open', { method: 'POST' });
};
`),
      bad('main/access.cpp', `
#include "pn532.h"
#include "lock.h"

static const uint32_t s_known[] = { 0x04A23B19, 0x5C668011 };

void access_task(void *)
{
    for (;;) {
        uint32_t uid = pn532_wait_uid();
        for (uint32_t k : s_known) {
»            if (k == uid) { lock_open(); break; }
        }
    }
}
`),
      bad('gate.py', `
from mfrc522 import SimpleMFRC522
import RPi.GPIO as GPIO
import time

reader = SimpleMFRC522()
OK_IDS = [584190764321, 493021874455]

while True:
    id, text = reader.read()
»    if id in OK_IDS:
        GPIO.output(RELAY, GPIO.LOW)
        time.sleep(2)
        GPIO.output(RELAY, GPIO.HIGH)
`),
      bad('nodered/flow.json', `
[
  { "id": "a1", "type": "pn532-reader", "name": "card" },
»  { "id": "a2", "type": "switch", "name": "is it me?", "property": "payload.uid",
    "rules": [ { "t": "eq", "v": "04a23b195c6680", "vt": "str" } ], "wires": [["a3"]] },
  { "id": "a3", "type": "ha-call-service", "service": "lock.unlock", "entityId": "lock.shed" }
]
`),
      bad('doors.csv', `
door,technology,keyA,keyB
»Main entrance,MIFARE Classic,FFFFFFFFFFFF,FFFFFFFFFFFF
Archive,MIFARE DESFire EV2,,
`),
      bad('public/gate.php', `
<?php
// called by the reader at the gate
$uid = $_GET["uid"];
»$q = $db->prepare("SELECT id FROM members WHERE card_uid = ? AND paid = 1");
$q->execute([$uid]);
if ($q->fetch()) {
  file_get_contents("http://192.0.2.9/relay/open");
}
`),
      bad('gym/entry.rb', `
require "sinatra"
require "ruby-nfc"

NFC::Reader.all.first.poll(Mifare::Classic::Tag) do |tag|
»  if Member.exists?(card_uid: tag.uid_hex)
    Door.open!
  end
end
`),
      bad('pico/door.py', `
from mfrc522 import MFRC522
from machine import Pin

CARDS = ["0x04a2b3c4", "0x1199aabb"]
relay = Pin(5, Pin.OUT)

while True:
    (stat, uid) = rdr.anticoll()
    card = "0x%02x%02x%02x%02x" % tuple(uid[:4])
»    if card in CARDS:
        relay.on()
`),
      bad('ultralight.py', `
from smartcard.System import readers

»UL_C_KEY = b"BREAKMEIFYOUCAN!"

def auth(conn):
    return ulc_authenticate(conn, UL_C_KEY)
`),
      bad('flipper/office.nfc', `
Filetype: Flipper NFC device
Version: 4
Device type: Mifare Classic
UID: 04 A2 3F 1B
»Block 3: FF FF FF FF FF FF FF 07 80 69 FF FF FF FF FF FF
`),
      bad('turnstile.sql', `
»CREATE FUNCTION may_enter(uid text) RETURNS boolean AS $$
  SELECT EXISTS (SELECT 1 FROM members WHERE card_uid = uid AND active);
$$ LANGUAGE sql;
`),
      bad('desfire.rs', `
use desfire::Card;

»const PICC_MASTER: [u8; 16] = [0x00; 16];

pub fn open(card: &mut Card) -> Result<()> {
    card.authenticate_aes(0, &PICC_MASTER)
}
`),
    ],
    good: [
      good('esphome/coffee.yaml', `
switch:
  - platform: gpio
    id: coffee_machine
    pin: GPIO26

pn532_spi:
  cs_pin: GPIO5
  on_tag:
    then:
      - lambda: |-
          if (x == "04-3A-91-22") {
            id(coffee_machine).turn_on();
          }
`),
      good('home/automations.yaml', `
- id: coffee
  trigger:
    - platform: tag
      tag_id: 04-3A-91-22
  action:
    - service: switch.turn_on
      target:
        entity_id: switch.coffee_machine
- id: blinds
  trigger:
    - platform: time
      at: "07:00:00"
  action:
    - service: cover.open_cover
      target:
        entity_id: cover.bedroom
`),
      good('tools/enrol.ino', `
#include <SPI.h>
#include <MFRC522.h>

MFRC522 mfrc522(10, 9);
MFRC522::MIFARE_Key factoryKey = {{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}};

// opens a blank card once and writes a key of its own to it
void enrol(byte block, const byte *newKey) {
  mfrc522.PCD_Authenticate(MFRC522::PICC_CMD_MF_AUTH_KEY_A, block, &factoryKey, &(mfrc522.uid));
  byte trailer[16];
  fillTrailer(trailer, newKey);
  mfrc522.MIFARE_Write(block, trailer, 16);
}
`),
      good('door/door.ino', `
#include <SPI.h>
#include <MFRC522.h>
#include "card_key.h"

MFRC522 mfrc522(10, 9);
MFRC522::MIFARE_Key key;

void setup() {
  SPI.begin();
  mfrc522.PCD_Init();
  loadCardKey(key.keyByte, MFRC522::MF_KEY_SIZE);
}

bool cardIsGenuine() {
  return mfrc522.PCD_Authenticate(MFRC522::PICC_CMD_MF_AUTH_KEY_A, 7, &key, &(mfrc522.uid)) == MFRC522::STATUS_OK;
}
`),
      good('config/access-control.yaml', `
site: head-office
readers:
  - name: main entrance
    type: desfire-ev2
    application: "010203"
    key_a: !secret door_card_key
`),
      good('src/now.cpp', `
#include <esp_now.h>
#include <WiFi.h>
#include "nfc_reader.h"

// the address for everyone, not a key
uint8_t broadcastAddress[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

void announce(const char *text) {
  esp_now_send(broadcastAddress, (const uint8_t *)text, strlen(text));
}
`),
      good('src/desfire.cpp', `
#include <freefare.h>
#include "vault.h"

int open_badge(MifareTag tag, const uint8_t *uid) {
  uint8_t badge_key[16];
  vault_derive_badge_key(uid, badge_key);
  MifareDESFireKey key = mifare_desfire_aes_key_new(badge_key);
  int res = mifare_desfire_connect(tag);
  if (res == 0) res = mifare_desfire_authenticate_aes(tag, 1, key);
  mifare_desfire_key_free(key);
  return res;
}
`),
      good('locker/locker.py', `
from pn532 import PN532_I2C
from lock import open_locker
from desfire import card_answers_challenge

reader = PN532_I2C()

while True:
    uid = reader.read_passive_target(timeout=0.5)
    if uid is None:
        continue
    if card_answers_challenge(reader, uid):
        open_locker()
`),
      good('museum/audio_guide.py', `
from mfrc522 import SimpleMFRC522
from player import play

TRACKS = {123456789012: "room1.mp3", 210987654321: "room2.mp3"}
reader = SimpleMFRC522()

while True:
    card_id, text = reader.read()
    if card_id in TRACKS:
        play(TRACKS[card_id])
`),
      good('esphome/kitchen.yaml', `
esphome:
  name: kitchen

pn532_i2c:

binary_sensor:
  - platform: pn532
    uid: 11-22-33-44
    name: "Coffee cup"
    on_press:
      then:
        - light.turn_on: counter_light
`),
      good('app/doors.py', `
from flask import Flask, request
from models import Card
from badge import check_signature
from relay import unlock_door

app = Flask(__name__)

@app.post("/rfid")
def card_seen():
    card = Card.query.filter_by(uid=request.json["uid"], active=True).first()
    if card is None or not check_signature(card, request.json["challenge"], request.json["answer"]):
        return "denied", 403
    unlock_door(card.door)
    return "granted"
`),
      good('app/attendance.py', `
from models import Card, Visit

def rfid_seen(uid):
    card = Card.query.filter_by(uid=uid).first()
    if card:
        Visit.create(card=card)
`),
      good('src/reader_loop.cpp', `
#include <MFRC522.h>
#include "door.h"

void loop() {
  String uid = readUid();
  if (uid == lastUid) return; // still the same card
  lastUid = uid;
  if (cardAnswersWithKey(uid)) unlockDoor();
}
`),
      good('server/scan.js', `
const express = require('express');
const door = require('./door');
const { cardProof } = require('./desfire');

const allowedCards = new Set(require('./cards.json'));
const app = express();
app.use(express.json());

app.post('/scan', (req, res) => {
  if (allowedCards.has(req.body.cardId) && cardProof(req.body.cardId, req.body.answer)) {
    door.unlock(5000);
    return res.json({ open: true });
  }
  res.status(403).json({ open: false });
});
`),
      good('shop/scan.js', `
// the reader at the till shows the price of what has this tag
app.post('/scan', (req, res) => {
  const item = items.find((i) => i.tagId === req.body.tagId);
  res.json({ name: item.name, price: item.price });
});
`),
      good('doors-new.csv', `
door,technology,keyA,keyB
Main entrance,MIFARE DESFire EV2,,
Archive,MIFARE DESFire EV3,,
`),
      good('gym/till.rb', `
require "ruby-nfc"

NFC::Reader.all.first.poll(Mifare::Classic::Tag) do |tag|
  member = Member.find_by(card_uid: tag.uid_hex)
  puts member&.name
end
`),
      good('ultralight_own.py', `
import os
from smartcard.System import readers

UL_C_KEY = bytes.fromhex(os.environ["UL_C_KEY"])

def auth(conn):
    return ulc_authenticate(conn, UL_C_KEY)
`),
      good('turnstile_ok.sql', `
CREATE FUNCTION may_enter(uid text, pin text) RETURNS boolean AS $$
  SELECT EXISTS (SELECT 1 FROM members WHERE card_uid = uid AND pin_hash = crypt(pin, pin_hash) AND active);
$$ LANGUAGE sql;
`),
    ],
  },
  'colosseum-t-002': {
    bad: [
      bad('main/token.c', `
#include "esp_log.h"
#include "nvs_flash.h"

static bool verify_token(const uint8_t *got, const uint8_t *want, size_t n)
{
    while (n--) {
»        if (*got++ != *want++) return false;
    }
    return true;
}
`),
      bad('src/safe.c', `
#include <avr/io.h>
#include "keypad.h"

static bool code_ok(const uint8_t *typed, const uint8_t *stored)
{
    for (uint8_t i = 0; i < 6; i++) {
»        if (typed[i] != stored[i])
            return false;
    }
    return true;
}
`),
      bad('src/frame_check.c', `
#include <string.h>
#include <mbedtls/cmac.h>

bool frame_is_genuine(const uint8_t *frame, size_t len, const uint8_t *received_mac)
{
    uint8_t calculated_mac[16];
    mbedtls_cipher_cmac(info, key, 128, frame, len, calculated_mac);
»    return memcmp(calculated_mac, received_mac, 16) == 0;
}
`),
      bad('src/pin_store.c', `
#include "ct.h"
#include "nvm.h"

bool pin_try(const uint8_t *pin_hash)
{
    uint8_t attempts = nvm_read_attempts();
    if (attempts >= 10) return false;

    if (!ct_memequal(pin_hash, nvm_pin_hash(), 32)) {
»        nvm_write_attempts(attempts + 1);
        return false;
    }
    nvm_write_attempts(0);
    return true;
}
`),
      bad('firmware/window_cam.ino', `
#include "esp_camera.h"
#include "soc/rtc_cntl_reg.h"

void setup() {
»  WRITE_PERI_REG(RTC_CNTL_BROWN_OUT_REG, 0); // it kept restarting on the old charger
  Serial.begin(115200);
  startCamera();
}
`),
      bad('src/unlock.c', `
#include "stm32f4xx_hal.h"
#include "unlock.h"

static const uint8_t unlock_key[16] = UNLOCK_KEY;

int try_unlock(const uint8_t *entered)
{
    for (int i = 0; i < 16; i++) {
»        if (entered[i] != unlock_key[i]) {
            return 0;
        }
    }
    HAL_GPIO_WritePin(LOCK_GPIO_Port, LOCK_Pin, GPIO_PIN_SET);
    return 1;
}
`),
      bad('main/api.c', `
#include "esp_log.h"
#include "mbedtls/md.h"
#include "api.h"

esp_err_t check_message(const uint8_t *body, size_t len, const uint8_t *received_mac)
{
    uint8_t expected_mac[32];
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), s_key, sizeof(s_key), body, len, expected_mac);
»    if (memcmp(expected_mac, received_mac, sizeof(expected_mac)) != 0) {
        return ESP_ERR_INVALID_MAC;
    }
    return ESP_OK;
}
`),
      bad('keypad_lock/keypad_lock.ino', `
#include <Keypad.h>
#include <Servo.h>

char enteredCode[7];
char masterCode[7] = "";
byte count = 0;

void loop() {
  char key = customKeypad.getKey();
  if (key) enteredCode[count++] = key;
  if (count == 6) {
    enteredCode[6] = 0;
»    if (!strcmp(enteredCode, masterCode)) {
      doorServo.write(90);
    }
    count = 0;
  }
}
`),
      bad('safe/safe.ino', `
#include <Keypad.h>
#include "store.h"

const int LOCK_PIN = 12;
String inputCode = "";
String storedPin = loadPin();

void onEnter() {
»  if (inputCode == storedPin) {
    digitalWrite(LOCK_PIN, HIGH);
  }
  inputCode = "";
}
`),
      bad('bootloader/main.c', `
#include "stm32l4xx_hal.h"
#include "ed25519.h"
#include "layout.h"

int main(void)
{
    HAL_Init();
    const image_header_t *h = (const image_header_t *)APP_START;

»    if (verify_image_signature(h, APP_START + sizeof(*h), h->length)) {
        jump_to_application(APP_START + sizeof(*h));
    }
    recovery_mode();
}
`),
      bad('sysbuild/mcuboot.conf', `
CONFIG_BOOT_SIGNATURE_TYPE_ECDSA_P256=y
CONFIG_BOOT_SIGNATURE_KEY_FILE="/keys/release-ec-p256.pem"
»CONFIG_BOOT_FIH_PROFILE_OFF=y
CONFIG_LOG=n
`),
      bad('scripts/build-secure-image.sh', r`
#!/bin/sh
set -e
»cmake -S . -B build -DTFM_PLATFORM=stm/stm32l562e_dk -DTFM_FIH_PROFILE=OFF \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build -- install
`),
      bad('sdkconfig.defaults', `
CONFIG_IDF_TARGET="esp32c6"
CONFIG_SECURE_BOOT=y
CONFIG_SECURE_BOOT_V2_ENABLED=y
CONFIG_SECURE_FLASH_ENC_ENABLED=y
CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y
»CONFIG_ESP_CRYPTO_DPA_PROTECTION_AT_STARTUP=n
`),
      bad('config/user_settings.h', `
#ifndef WOLFSSL_USER_SETTINGS_H
#define WOLFSSL_USER_SETTINGS_H

#define WOLFSSL_GENERAL_ALIGNMENT 4
#define HAVE_ECC
#define NO_OLD_TLS
/* the compiler warned about timing */
»#define WC_NO_HARDEN

#endif
`),
      bad('gate/gate.ino', `
#include <WiFi.h>
#include "soc/rtc_cntl_reg.h"

const int GATE_LOCK = 26;

void setup() {
»  WRITE_PERI_REG(RTC_CNTL_BROWN_OUT_REG, 0);
  pinMode(GATE_LOCK, OUTPUT);
  digitalWrite(GATE_LOCK, HIGH);
  connectWifi();
}

void unlockGate() {
  digitalWrite(GATE_LOCK, LOW);
}
`),
      bad('src/pin.c', `
#include <avr/eeprom.h>
#include "pin.h"

uint8_t check_entry(const char *entered_pin)
{
    uint8_t attempts = eeprom_read_byte(&ee_attempts);
    if (attempts >= MAX_ATTEMPTS) return LOCKED;
    if (ct_equal(entered_pin, stored_pin, PIN_LENGTH) == 0) {
        attempts++;
»        eeprom_update_byte(&ee_attempts, attempts);
        return WRONG;
    }
    return OPEN;
}
`),
      bad('bootloader/start.c', `
#include "stm32g4xx_hal.h"
#include "signature.h"
#include "layout.h"

int main(void)
{
    HAL_Init();
    bool valid = verify_signature((const uint8_t *)APP_START, APP_SIZE, (const uint8_t *)SIG_START);
»    if (valid) {
        jump_to_application(APP_START);
    }
    while (1) blink_error();
}
`),
      bad('src/frame.c', `
#include "nrf.h"
#include "aes_gcm.h"

int open_frame(uint8_t *frame, size_t len, uint8_t *out)
{
    uint8_t expected_tag[16];
    aes_gcm_open(&ctx, frame, len - 16, out, expected_tag);
»    if (memcmp(expected_tag, frame + len - 16, 16)) {
        return -1;
    }
    return 0;
}
`),
      bad('safe/main.py', `
from machine import Pin
import secrets_store

STORED_PIN = secrets_store.read("pin")
bolt = Pin(14, Pin.OUT)


def check(entered):
    for i in range(len(STORED_PIN)):
»        if entered[i] != STORED_PIN[i]:
            return False
    return True
`),
      bad('boot/verify.c', `
#include "stm32f4xx_hal.h"
#include "aes_cmac.h"

int image_ok(const uint8_t *img, size_t len)
{
  uint8_t mac[16];

  aes_cmac(boot_key, img, len, mac);
»  return memcmp(mac, img + len, sizeof(mac)) == 0;
}
`),
      bad('lock/lock.ino', `
#include <Keypad.h>
#include "code.h"

void loop() {
  char key = keypad.getKey();
  if (!key) return;
  entry += key;
  if (entry.length() < 6) return;
»  if (codeIsValid(entry)) {
    unlockDoor();
  }
  entry = "";
}
`),
      bad('bootloader/main.c', `
#include "stm32l4xx.h"
#include "sha256.h"

void start(void)
{
  sha256(APP_START, APP_LENGTH, calculated_hash);
»  if (memcmp(calculated_hash, stored_hash, 32) != 0) {
    enter_dfu();
  }
  jump_to_app(APP_START);
}
`),
      bad('scripts/build-wolfssl.sh', `
#!/bin/sh
set -e
cd third_party/wolfssl
»./configure --host=arm-none-eabi --enable-cryptonly --disable-harden --disable-examples
make -j4
`),
      bad('firmware/config.mk', `
BOARD := lockbox
»CFLAGS += -DDISABLE_GLITCH_DETECTOR
CFLAGS += -Os
`),
      bad('lib/pin.py', `
from machine import Pin, reset

def right(entered, stored):
    for a, b in zip(entered, stored):
»        if a != b:
            return False
    return len(entered) == len(stored)
`),
      bad('src/unlock.c', `
#include "nrf_gpio.h"

bool password_ok(const uint8_t *in, const uint8_t *pw, size_t n)
{
    while (n--) {
»        if (*in++ != *pw++) return false;
    }
    return true;
}
`),
      bad('src/pin.rs', `
#![no_std]

pub fn check(entered: &[u8; 4], stored: &[u8; 4]) -> bool {
    for i in 0..4 {
»        if entered[i] != stored[i] {
            return false;
        }
    }
    true
}
`),
      bad('src/auth.rs', `
#![no_std]
use sha2::{Digest, Sha256};

pub fn unlock(pin: &[u8], stored: &[u8; 32]) -> bool {
    let h = Sha256::digest(pin);
»    h.as_slice() == stored
}
`),
      bad('src/keypad.c', `
#include <stdbool.h>
#include "eeprom.h"

bool pin_ok(const char *entered)
{
    char pin[7];
    eeprom_read(PIN_ADDR, pin, sizeof pin);
    for (int i = 0; i < 6; i++) {
»        if (entered[i] != pin[i])
            return false;
    }
    return true;
}
`),
      bad('src/pin.ino', `
#include <Keypad.h>
#include <EEPROM.h>

void check() {
  for (byte i = 0; i < 4; i++) {
»    if (typed[i] != EEPROM.read(i)) { fail(); return; }
  }
  openDoor();
}
`),
      bad('fw/otp.c', `
#include "hal.h"

int otp_verify(uint32_t code)
{
    char want[7], got[7];
    totp(secret_key, now(), want);
    snprintf(got, sizeof got, "%06lu", code);
»    return strcmp(want, got) == 0;
}
`),
    ],
    good: [
      good('main/buttons.c', `
#include "driver/gpio.h"

static bool check_pins(const uint8_t *now, const uint8_t *before, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (now[i] != before[i]) return true;
    }
    return false;
}
`),
      good('src/pin_store.c', `
#include "ct.h"
#include "nvm.h"

bool pin_try(const uint8_t *pin_hash)
{
    uint8_t attempts = nvm_read_attempts();
    if (attempts >= 10) return false;

    nvm_write_attempts(attempts + 1);
    if (!ct_memequal(pin_hash, nvm_pin_hash(), 32)) {
        return false;
    }
    nvm_write_attempts(0);
    return true;
}
`),
      good('src/espnow.cpp', `
#include <esp_now.h>
#include <WiFi.h>

static bool sameMac(const uint8_t *rxMac, const uint8_t *mac) {
  for (int i = 0; i < 6; i++) {
    if (rxMac[i] != mac[i]) return false;
  }
  return true;
}
`),
      good('src/frame_check.c', `
#include <mbedtls/cmac.h>
#include <mbedtls/constant_time.h>

bool frame_is_genuine(const uint8_t *frame, size_t len, const uint8_t *received_mac)
{
    uint8_t calculated_mac[16];
    mbedtls_cipher_cmac(info, key, 128, frame, len, calculated_mac);
    return mbedtls_ct_memcmp(calculated_mac, received_mac, 16) == 0;
}
`),
      good('buttons/main.py', `
from machine import Pin

now_pins = [0] * 4
last_pins = [0] * 4

def scan():
    for i in range(4):
        if now_pins[i] != last_pins[i]:
            return i
`),
      good('src/unlock.c', `
#include "stm32f4xx_hal.h"
#include "unlock.h"

int try_unlock(const uint8_t *entered)
{
    volatile uint8_t difference = 0;
    for (int i = 0; i < 16; i++) {
        difference |= entered[i] ^ unlock_key[i];
    }
    return difference == 0;
}
`),
      good('main/api.c', `
#include "esp_log.h"
#include "mbedtls/constant_time.h"

esp_err_t check_message(const uint8_t *received_mac)
{
    uint8_t expected_mac[32];
    calculate(expected_mac);
    if (mbedtls_ct_memcmp(expected_mac, received_mac, sizeof(expected_mac)) != 0) {
        return ESP_ERR_INVALID_MAC;
    }
    return ESP_OK;
}
`),
      good('main/espnow.c', `
#include "esp_now.h"
#include <string.h>

static void on_receive(const esp_now_recv_info_t *info, const uint8_t *data, int len)
{
    if (memcmp(info->src_addr, s_peer_mac, ESP_NOW_ETH_ALEN) != 0) {
        return;
    }
    if (strcmp((const char *)data, "ping") == 0) reply();
}
`),
      good('bootloader/main.c', `
#include "stm32l4xx_hal.h"
#include "fih.h"

int main(void)
{
    fih_int ok = FIH_FAILURE;
    FIH_CALL(verify_image_signature, ok, APP_START);
    if (fih_not_eq(ok, FIH_SUCCESS)) recovery_mode();
    random_delay();
    if (fih_eq(ok, FIH_SUCCESS)) jump_to_application(APP_START);
    recovery_mode();
}
`),
      good('sysbuild/mcuboot.conf', `
CONFIG_BOOT_SIGNATURE_TYPE_ECDSA_P256=y
CONFIG_BOOT_SIGNATURE_KEY_FILE="/keys/release-ec-p256.pem"
CONFIG_BOOT_FIH_PROFILE_HIGH=y
`),
      good('src/pin.c', `
#include <avr/eeprom.h>
#include "pin.h"

uint8_t check_entry(const char *entered_pin)
{
    uint8_t attempts = eeprom_read_byte(&ee_attempts);
    if (attempts >= MAX_ATTEMPTS) return LOCKED;
    attempts++;
    eeprom_update_byte(&ee_attempts, attempts);
    if (ct_equal(entered_pin, stored_pin, PIN_LENGTH) == 0) return WRONG;
    eeprom_update_byte(&ee_attempts, 0);
    return OPEN;
}
`),
      good('camera/camera.ino', `
#include "esp_camera.h"
#include "soc/rtc_cntl_reg.h"

void setup() {
  // the brown-out detector stays on: a bigger capacitor cured the resets
  Serial.begin(115200);
  startCamera();
}
`),
      good('src/server.c', `
#include <stdio.h>
#include <string.h>
#include "main.h"
#include "sample.h"

int same_option(const char *option, const char *user_code)
{
    return strcmp(option, user_code) == 0;
}
`),
      good('safe/main.py', `
from machine import Pin
import secrets_store

STORED_PIN = secrets_store.read("pin")
bolt = Pin(14, Pin.OUT)


def check(entered):
    wrong = len(entered) ^ len(STORED_PIN)
    for a, b in zip(entered, STORED_PIN):
        wrong |= ord(a) ^ ord(b)
    return wrong == 0
`),
      good('net/station.c', `
#include "esp_wifi.h"

static bool from_us(const uint8_t *frame)
{
  return memcmp(frame + 6, own_mac, 6) == 0;
}
`),
      good('lock/lock.ino', `
#include <Keypad.h>
#include "code.h"

void loop() {
  char key = keypad.getKey();
  if (!key) return;
  entry += key;
  if (entry.length() < 6) return;
  if (codeIsValid(entry)) {
    delayMicroseconds(random(20, 400));
    if (doubleCheck(entry)) unlockDoor();
  }
  entry = "";
}
`),
      good('lib/pin-safe.py', `
from machine import Pin, reset

def right(entered, stored):
    diff = len(entered) ^ len(stored)
    for a, b in zip(entered, stored):
        diff |= ord(a) ^ ord(b)
    return diff == 0
`),
      good('src/unlock.c', `
#include "nrf_gpio.h"

bool password_ok(const uint8_t *in, const uint8_t *pw, size_t n)
{
    volatile uint8_t d = 0;
    while (n--) d |= *in++ ^ *pw++;
    return d == 0;
}
`),
      good('src/pin.rs', `
#![no_std]
use subtle::ConstantTimeEq;

pub fn check(entered: &[u8; 4], stored: &[u8; 4]) -> bool {
    entered.ct_eq(stored).into()
}
`),
      good('src/auth_ct.rs', `
#![no_std]
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub fn unlock(pin: &[u8], stored: &[u8; 32]) -> bool {
    Sha256::digest(pin).ct_eq(stored).into()
}
`),
      good('src/keypad_even.c', `
#include <stdbool.h>
#include "eeprom.h"

bool pin_ok(const char *entered)
{
    char pin[7];
    volatile uint8_t diff = 0;
    eeprom_read(PIN_ADDR, pin, sizeof pin);
    for (int i = 0; i < 6; i++)
        diff |= entered[i] ^ pin[i];
    return diff == 0;
}
`),
      good('src/pin_even.ino', `
#include <Keypad.h>
#include <EEPROM.h>

void check() {
  byte diff = 0;
  for (byte i = 0; i < 4; i++) {
    diff |= typed[i] ^ EEPROM.read(i);
  }
  if (diff == 0) openDoor(); else fail();
}
`),
      good('fw/otp_even.c', `
#include "hal.h"
#include "mbedtls/constant_time.h"

int otp_verify(uint32_t code)
{
    char want[7], got[7];
    totp(secret_key, now(), want);
    snprintf(got, sizeof got, "%06lu", code);
    return mbedtls_ct_memcmp(want, got, 6) == 0;
}
`),
    ],
  },
  'colosseum-t-003': {
    bad: [
      bad('Core/Src/options.c', `
#include "stm32h5xx_hal.h"

void set_options(void)
{
  FLASH_OBProgramInitTypeDef ob = {0};
  ob.OptionType = OPTIONBYTE_PROD_STATE;
»  ob.ProductState = OB_PROD_STATE_OPEN;
  HAL_FLASHEx_OBProgram(&ob);
}
`),
      bad('Core/Src/protect.c', `
#include "main.h"

void set_option_bytes(void)
{
  FLASH_OBProgramInitTypeDef OBInit = {0};
  HAL_FLASH_Unlock();
  HAL_FLASH_OB_Unlock();
  OBInit.OptionType = OPTIONBYTE_RDP;
»  OBInit.RDPLevel = OB_RDP_LEVEL_0;
  HAL_FLASHEx_OBProgram(&OBInit);
  HAL_FLASH_OB_Launch();
}
`),
      bad('src/startup.c', `
#include "stm32f10x_flash.h"

void prepare_flash(void)
{
    FLASH_Unlock();
»    FLASH_ReadOutProtection(DISABLE);
    FLASH_Lock();
}
`),
      bad('production/flash.sh', r`
#!/bin/bash
# writes the release firmware to every board on the panel
set -e
openocd -f interface/stlink.cfg -f target/stm32f1x.cfg \
»  -c "init" -c "reset halt" -c "stm32f1x unlock 0" -c "reset halt" \
  -c "program build/release.elf verify reset exit"
`),
      bad('tools/program_board.py', `
import subprocess

def program(serial, image):
»    subprocess.run(["nrfjprog", "--recover"], check=True)
    subprocess.run(["nrfjprog", "--program", image, "--verify", "--snr", serial], check=True)
    subprocess.run(["nrfjprog", "--reset", "--snr", serial], check=True)
`),
      bad('Makefile', `
MCU = atmega328p
PROGRAMMER = -c usbasp

flash: main.hex
»	avrdude $(PROGRAMMER) -p $(MCU) -U flash:w:main.hex:i -U lfuse:w:0xE2:m -U lock:w:0xFF:m

clean:
	rm -f *.hex *.elf *.o
`),
      bad('src/config_bits.h', `
// PIC18F4550 configuration
#pragma config FOSC = INTOSCIO_EC
#pragma config WDT = OFF
#pragma config MCLRE = ON
#pragma config LVP = OFF
»#pragma config CP0 = OFF, CP1 = OFF, CP2 = OFF, CP3 = OFF
#pragma config CPB = ON

#include <xc.h>
`),
      bad('startup/crp.c', `
#include "cr_section_macros.h"
#include <NXP/crp.h>

»__CRP const unsigned int CRP_WORD = CRP_NO_CRP;
`),
      bad('sdkconfig.release', `
CONFIG_IDF_TARGET="esp32"
CONFIG_SECURE_BOOT=y
CONFIG_SECURE_BOOT_V2_ENABLED=y
CONFIG_SECURE_FLASH_ENC_ENABLED=y
CONFIG_SECURE_BOOT_REQUIRE_ALREADY_ENABLED=y
»CONFIG_SECURE_BOOT_ALLOW_JTAG=y
`),
      bad('boards/tracker/prj.conf', `
CONFIG_BT=y
CONFIG_BT_PERIPHERAL=y
CONFIG_GPIO=y
»CONFIG_NRF_APPROTECT_DISABLE=y
CONFIG_SIZE_OPTIMIZATIONS=y
`),
      bad('lab/openocd.cfg', `
source [find interface/cmsis-dap.cfg]
source [find target/stm32g4x.cfg]
adapter speed 4000
»bindto 0.0.0.0
gdb_port 3333
telnet_port 4444
`),
      bad('compose.yaml', `
services:
  debugger:
    image: registry.example.com/firmware-tools:2.4
    devices:
      - /dev/bus/usb
    ports:
      - "3333:3333"
»    command: pyocd gdbserver --allow-remote --persist -t nrf52840
`),
      bad('device/example/panel/system.prop', `
persist.sys.usb.config=mtp,adb
»ro.adb.secure=0
ro.sf.lcd_density=160
`),
      bad('board/panel/uboot.env', `
console=ttyS0,115200
»bootargs=console=ttyS0,115200 root=/dev/mmcblk0p2 rw kgdboc=ttyS0,115200
bootcmd=run mmcboot
`),
      bad('boot/config.txt', `
# settings of the Raspberry Pi in the control cabinet
arm_64bit=1
dtparam=i2c_arm=on
»enable_jtag_gpio=1
`),
      bad('lab/pyocd.yaml', `
target_override: stm32f407vg
frequency: 4000000
»serve_local_only: false
`),
      bad('config/meter.yaml', `
device:
  chip: stm32l4
  region: eu
»  readout_protection_level: 0
  watchdog_seconds: 8
`),
      bad('config/production.h', `
#ifndef PRODUCTION_H
#define PRODUCTION_H

#define LOG_LEVEL 1
»#define ENABLE_SWD_DEBUG 1
#define ENABLE_WATCHDOG 1

#endif
`),
      bad('builds.json', `
{
  "name": "door-unit",
  "build": "release",
  "optimize": "size",
»  "jtagEnabled": true,
  "watchdog": true
}
`),
      bad('src/option_bytes.rs', `
use stm32f4xx_hal::pac;

pub fn prepare(flash: &pac::FLASH) {
    unlock_options(flash);
»    flash.optcr.modify(|_, w| unsafe { w.rdp().bits(0xAA) });
    flash.optcr.modify(|_, w| w.optstrt().set_bit());
}
`),
      bad('boot/usercfg.txt', `
dtparam=audio=off
enable_uart=0
»enable_jtag_gpio=1
`),
      bad('platformio.ini', `
[env:production]
platform = ststm32
board = bluepill_f103c8
build_flags =
»  -D ENABLE_JTAG=1
  -D RELEASE
`),
      bad('lpc/crp.S', `
    .section .crp, "a"
/* no code read protection */
»    .word 0xFFFFFFFF
`),
      bad('playbooks/tablets.yml', `
- hosts: tablets
  tasks:
    - name: keep adb open for remote support
»      shell: adb -s {{ serial }} tcpip 5555
`),
      bad('.github/workflows/release.yml', `
name: release
jobs:
  image:
    steps:
      - run: |
          idf.py -D SDKCONFIG_DEFAULTS=sdkconfig.release build
»          echo "CONFIG_SECURE_BOOT_ALLOW_JTAG=y" >> sdkconfig.release
`),
      bad('src/fuses.c', `
#include <avr/io.h>

»LOCKBITS = 0xFF;
FUSES = { .low = 0xE2, .high = 0xD9, .extended = 0xFF };
`),
      bad('sdkconfig.defaults', `
CONFIG_IDF_TARGET="esp32c3"
CONFIG_ESPTOOLPY_FLASHSIZE_4MB=y
»CONFIG_ESP_SYSTEM_PANIC_GDBSTUB=y
`),
      bad('boards/controller/configs/nsh/defconfig', `
CONFIG_ARCH="arm"
CONFIG_ARCH_CHIP_STM32=y
»CONFIG_STM32_JTAG_SW_ENABLE=y
CONFIG_STM32_USART2=y
`),
      bad('boot/cmdline.txt', `
»console=ttyAMA0,115200 kgdboc=ttyAMA0,115200 kgdbwait root=/dev/mmcblk0p2 rootwait
`),
      bad('ra_cfg/bsp_mcu_family_cfg.h', `
#define BSP_CFG_ID_CODE_MODE (0xFFFFFFFF)
»#define BSP_CFG_ID_CODE_LONG_1 (0xFFFFFFFF)
#define BSP_CFG_ID_CODE_LONG_2 (0xFFFFFFFF)
`),
      bad('factory.sh', `
#!/bin/sh
commander flash app.hex --device EFR32MG21
»commander device unlock --device EFR32MG21
`),
      bad('meta-lamp/recipes-core/images/lamp-image.bb', `
SUMMARY = "Lamp image"
inherit core-image
»IMAGE_FEATURES += "tools-debug eclipse-debug"
IMAGE_INSTALL += "gdbserver strace"
`),
    ],
    good: [
      good('Core/Src/options.c', `
#include "stm32h5xx_hal.h"

void set_options(void)
{
  FLASH_OBProgramInitTypeDef ob = {0};
  ob.OptionType = OPTIONBYTE_PROD_STATE;
  ob.ProductState = OB_PROD_STATE_CLOSED;
  HAL_FLASHEx_OBProgram(&ob);
}
`),
      good('system/core/rootdir/init.rc', `
on property:ro.debuggable=1
    start console
`),
      good('compose.yaml', `
services:
  api:
    image: registry.example.com/api:dev
    command: gdbserver :2345 /app/api
    ports:
      - "127.0.0.1:2345:2345"
`),
      good('Core/Src/protect.c', `
#include "main.h"

void lock_read_out(void)
{
  FLASH_OBProgramInitTypeDef OBInit = {0};
  HAL_FLASHEx_OBGetConfig(&OBInit);
  if (OBInit.RDPLevel == OB_RDP_LEVEL_0) {
    HAL_FLASH_Unlock();
    HAL_FLASH_OB_Unlock();
    OBInit.OptionType = OPTIONBYTE_RDP;
    OBInit.RDPLevel = OB_RDP_LEVEL_1;
    HAL_FLASHEx_OBProgram(&OBInit);
    HAL_FLASH_OB_Launch();
  }
}
`),
      good('production/flash.sh', r`
#!/bin/bash
set -e
openocd -f interface/stlink.cfg -f target/stm32f1x.cfg \
  -c "init" -c "reset halt" -c "stm32f1x unlock 0" -c "reset halt" \
  -c "program build/release.elf verify" \
  -c "stm32f1x lock 0" -c "reset" -c "exit"
`),
      good('lab/openocd.cfg', `
source [find interface/cmsis-dap.cfg]
source [find target/stm32g4x.cfg]
bindto 127.0.0.1
gdb_port 3333
`),
      good('src/config_bits.h', `
#pragma config WDT = OFF
#pragma config LVP = OFF
#pragma config CP0 = ON, CP1 = ON, CP2 = ON, CP3 = ON
#pragma config CPB = ON

#include <xc.h>
`),
      good('sdkconfig.release', `
CONFIG_IDF_TARGET="esp32"
CONFIG_SECURE_BOOT=y
CONFIG_SECURE_BOOT_V2_ENABLED=y
CONFIG_SECURE_FLASH_ENC_ENABLED=y
CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y
CONFIG_SECURE_DISABLE_ROM_DL_MODE=y
# CONFIG_SECURE_BOOT_ALLOW_JTAG is not set
`),
      good('device/example/panel/system.prop', `
persist.sys.usb.config=mtp
ro.adb.secure=1
`),
      good('scripts/debug-local.sh', `
#!/bin/sh
# only for the computer it runs on
gdbserver localhost:2345 ./build/app &
openocd -f board/st_nucleo_f4.cfg -c "program build/app.elf verify reset exit"
`),
      good('Drivers/flash_ex.h', `
#define OB_RDP_LEVEL_0   ((uint8_t)0xAA)
#define OB_RDP_LEVEL_1   ((uint8_t)0x55)
#define IS_OB_RDP_LEVEL(LEVEL) (((LEVEL) == OB_RDP_LEVEL_0) || ((LEVEL) == OB_RDP_LEVEL_1))
`),
      good('config/meter.yaml', `
device:
  chip: stm32l4
  region: eu
  readout_protection_level: 1
  watchdog_seconds: 8
`),
      good('builds.json', `
{
  "name": "door-unit",
  "build": "release",
  "optimize": "size",
  "jtagEnabled": false,
  "watchdog": true
}
`),
      good('config/bench.yaml', `
# only for the board on the desk
name: bench
jtag: enabled
swd: enabled
`),
      good('release/sdkconfig.defaults', `
CONFIG_IDF_TARGET="esp32c3"
CONFIG_ESP_SYSTEM_PANIC_PRINT_REBOOT=y
# CONFIG_ESP_SYSTEM_PANIC_GDBSTUB is not set
`),
      good('boards/controller/configs/release/defconfig', `
CONFIG_ARCH="arm"
CONFIG_ARCH_CHIP_STM32=y
CONFIG_STM32_JTAG_DISABLE=y
`),
      good('boot_ok/cmdline.txt', `
console=ttyAMA0,115200 root=/dev/mmcblk0p2 rootwait quiet
`),
      good('ra_cfg_ok/bsp_mcu_family_cfg.h', `
#define BSP_CFG_ID_CODE_MODE (0xC0000000)
#define BSP_CFG_ID_CODE_LONG_1 (FACTORY_ID_CODE_1)
#define BSP_CFG_ID_CODE_LONG_2 (FACTORY_ID_CODE_2)
`),
      good('factory_locked.sh', `
#!/bin/sh
commander device unlock --device EFR32MG21
commander flash app.hex --device EFR32MG21
commander security lock --device EFR32MG21
`),
      good('meta-lamp/recipes-core/images/lamp-image-ship.bb', `
SUMMARY = "Lamp image"
inherit core-image
IMAGE_FEATURES += "read-only-rootfs"
IMAGE_INSTALL += "lamp-app"
`),
    ],
  },
  'colosseum-t-004': {
    bad: [
      bad('device/example/panel/device.mk', `
PRODUCT_NAME := panel
»PRODUCT_DEFAULT_DEV_CERTIFICATE := build/make/target/product/security/testkey
PRODUCT_PACKAGES += PanelApp
`),
      bad('main/update.c', `
#include "esp_https_ota.h"

extern const uint8_t server_cert_pem_start[] asm("_binary_ca_cert_pem_start");

void update_task(void *arg)
{
    esp_http_client_config_t http = {
        .url = CONFIG_UPDATE_URL,
        .cert_pem = (char *)server_cert_pem_start,
»        .skip_cert_common_name_check = true,
    };
    esp_https_ota_config_t ota = { .http_config = &http };
    esp_https_ota(&ota);
}
`),
      bad('sdkconfig.defaults', `
CONFIG_ESP_WIFI_ENABLED=y
CONFIG_ESP_TLS_INSECURE=y
»CONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY=y
CONFIG_MQTT_PROTOCOL_311=y
`),
      bad('sdkconfig.defaults', `
CONFIG_PARTITION_TABLE_TWO_OTA=y
»CONFIG_SECURE_BOOT=n
CONFIG_SECURE_FLASH_ENC_ENABLED=n
CONFIG_ESPTOOLPY_FLASHSIZE_4MB=y
`),
      bad('sdkconfig', `
#
# Automatically generated file. DO NOT EDIT.
# Espressif IoT Development Framework (ESP-IDF) 5.3.1 Project Configuration
#
»CONFIG_IDF_TARGET="esp32s3"
CONFIG_IDF_TARGET_ESP32S3=y
CONFIG_BOOTLOADER_LOG_LEVEL=3
# CONFIG_SECURE_BOOT is not set
# CONFIG_SECURE_FLASH_ENC_ENABLED is not set
CONFIG_ESPTOOLPY_FLASHSIZE="8MB"
CONFIG_ESP_WIFI_ENABLED=y
`),
      bad('sysbuild/mcuboot.conf', `
CONFIG_BOOT_MAX_IMG_SECTORS=256
»CONFIG_BOOT_SIGNATURE_TYPE_NONE=y
CONFIG_BOOT_SWAP_USING_SCRATCH=y
`),
      bad('app/prj.conf', `
CONFIG_BOOTLOADER_MCUBOOT=y
»CONFIG_MCUBOOT_SIGNATURE_KEY_FILE="bootloader/mcuboot/root-rsa-2048.pem"
CONFIG_IMG_MANAGER=y
CONFIG_STREAM_FLASH=y
`),
      bad('scripts/release.sh', r`
#!/bin/sh
set -e
west build -b nrf52840dk_nrf52840 app
»imgtool sign --key bootloader/mcuboot/root-ec-p256.pem --header-size 0x200 --align 4 \
  --version "$VERSION" --slot-size 0x76000 build/zephyr/zephyr.bin release.bin
`),
      bad('device/example/panel/BoardConfig.mk', `
BOARD_AVB_ENABLE := true
BOARD_AVB_ALGORITHM := SHA256_RSA2048
»BOARD_AVB_MAKE_VBMETA_IMAGE_ARGS += --flags 3
BOARD_FLASH_BLOCK_SIZE := 131072
`),
      bad('board/example/gateway/gateway.env', `
bootcmd=run load_fit; bootm $loadaddr
loadaddr=0x82000000
»verify=no
load_fit=fatload mmc 0:1 $loadaddr fitImage
`),
      bad('configs/gateway_defconfig', `
CONFIG_ARM=y
CONFIG_TARGET_GATEWAY=y
CONFIG_FIT=y
CONFIG_FIT_SIGNATURE=y
»CONFIG_LEGACY_IMAGE_FORMAT=y
CONFIG_BOOTDELAY=-2
`),
      bad('blinds/blinds.ino', `
#include <ESP8266WiFi.h>
#include <ArduinoOTA.h>
#include "secrets.h"

void setup() {
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  while (WiFi.status() != WL_CONNECTED) delay(500);
  ArduinoOTA.setHostname("blinds");
»  ArduinoOTA.begin();
}

void loop() {
  ArduinoOTA.handle();
}
`),
      bad('esphome/heating.yaml', `
esphome:
  name: heating

esp32:
  board: esp32dev

logger:

api:
  encryption:
    key: !secret api_key

»ota:
  - platform: esphome

wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password
`),
      bad('src/web.cpp', `
#include <ESPAsyncWebServer.h>
#include <ElegantOTA.h>

AsyncWebServer server(80);

void startWeb() {
  server.on("/", HTTP_GET, [](AsyncWebServerRequest *request) { request->send(200, "text/plain", "Heating"); });
»  ElegantOTA.begin(&server);
  server.begin();
}
`),
      bad('src/update.cpp', `
#include <HTTPUpdate.h>
#include <WiFiClient.h>
#include "version.h"

void checkForUpdate() {
  WiFiClient client;
»  t_httpUpdate_return ret = httpUpdate.update(client, "http://updates.example.com/heating/latest.bin", FW_VERSION);
  if (ret == HTTP_UPDATE_FAILED) Serial.println(httpUpdate.getLastErrorString());
}
`),
      bad('main/Kconfig.defaults/sdkconfig.defaults', `
CONFIG_PARTITION_TABLE_TWO_OTA=y
CONFIG_EXAMPLE_FIRMWARE_UPGRADE_URL="http://updates.example.com/fw.bin"
»CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP=y
`),
      bad('usr/sbin/update-firmware', `
#!/bin/sh
cd /tmp
»wget -q http://updates.example.com/gateway/latest.bin -O fw.bin
flashcp -v fw.bin /dev/mtd1
reboot
`),
      bad('scripts/update-bios.sh', `
#!/bin/bash
set -e
»curl -o /tmp/bios.rom http://firmware.example.com/board/bios.rom
flashrom -p internal -w /tmp/bios.rom
reboot
`),
      bad('main/ota.c', `
#include "esp_https_ota.h"
#include "esp_http_client.h"

void ota_task(void *arg)
{
    esp_http_client_config_t config = {
        .url = CONFIG_FIRMWARE_URL,
        .timeout_ms = 5000,
»        .skip_cert_common_name_check = true,
    };
    esp_https_ota_config_t ota_config = { .http_config = &config };
    if (esp_https_ota(&ota_config) == ESP_OK) esp_restart();
}
`),
      bad('src/self_update.cpp', `
#include <HTTPUpdate.h>
#include <WiFiClientSecure.h>

void selfUpdate(const char *url) {
  WiFiClientSecure client;
»  client.setInsecure();
  httpUpdate.rebootOnUpdate(true);
  httpUpdate.update(client, url);
}
`),
      bad('platformio.ini', `
[env:blinds]
platform = espressif8266
board = d1_mini
framework = arduino
»upload_protocol = espota
upload_port = blinds.local
`),
      bad('scripts/refresh-bios.sh', `
#!/bin/bash
set -e
»flashrom -p internal --wp-disable
flashrom -p internal -w /opt/firmware/board.rom
`),
      bad('etc/default/grub', `
GRUB_DEFAULT=0
GRUB_TIMEOUT=5
»GRUB_CMDLINE_LINUX_DEFAULT="quiet splash iomem=relaxed"
GRUB_CMDLINE_LINUX=""
`),
      bad('etc/fwupd/fwupd.conf', `
[fwupd]
DisabledPlugins=
»OnlyTrusted=false
P2pPolicy=metadata
`),
      bad('overlay/etc/mender/mender.conf', `
{
  "InventoryPollIntervalSeconds": 28800,
  "UpdatePollIntervalSeconds": 1800,
  "RootfsPartA": "/dev/mmcblk0p2",
  "RootfsPartB": "/dev/mmcblk0p3",
»  "ServerURL": "https://updates.example.com"
}
`),
      bad('gateway/config.yaml', `
device: gateway-2
firmware:
  update_url: https://updates.example.com/gateway
  check_hours: 6
»  verify_signature: false
`),
      bad('updater.py', `
import subprocess
import requests


def update():
»    firmware = requests.get("http://updates.example.com/gateway/latest.bin", timeout=60)
    with open("/tmp/firmware.bin", "wb") as f:
        f.write(firmware.content)
    subprocess.run(["mtd", "write", "/tmp/firmware.bin", "firmware"], check=True)
`),
      bad('device/main.py', `
import machine, urequests, esp32

def update():
»    r = urequests.get("http://updates.example.com/app.bin")
    part = esp32.Partition(esp32.Partition.RUNNING).get_next_update()
    part.writeblocks(0, r.content)
    part.set_boot()
`),
      bad('include/board.h', `
#define BOARD_NAME "gateway"
»#define SECURE_BOOT_ENABLED 0
#define FLASH_ENCRYPTION_ENABLED 0
`),
      bad('.github/workflows/firmware.yml', `
jobs:
  fw:
    steps:
»      - run: west build -b nrf52840dk_nrf52840 -- -DCONFIG_BOOT_SIGNATURE_TYPE_NONE=y
      - run: west flash
`),
      bad('gateway/update.go', `
package gateway

func update() error {
»	resp, err := http.Get("http://updates.example.com/gateway/rootfs.img")
	if err != nil { return err }
	out, _ := os.Create("/tmp/rootfs.img")
	io.Copy(out, resp.Body)
	return exec.Command("dd", "if=/tmp/rootfs.img", "of=/dev/mmcblk0p2").Run()
}
`),
      bad('etc/swupdate.cfg', `
globals :
{
  verbose = true;
»  nocheckcert = true;
};
suricatta :
{
  url = "https://updates.example.com";
};
`),
      bad('tasmota/setup.txt', `
Backlog SSID1 office;
»OtaUrl http://ota.example.com/tasmota/release/tasmota.bin.gz
Upgrade 1
`),
      bad('cloud/ota/handler.ts', `
export async function manifest(req: Request) {
  const latest = await db.releases.latest('thermostat');
  return Response.json({
    version: latest.version,
»    url: \`http://cdn.example.com/firmware/\${latest.file}.bin\`,
  });
}
`),
      bad('bootloader/CMakeLists.txt', `
cmake_minimum_required(VERSION 3.20)
set(BOARD lockbox)
»set(SECURE_BOOT OFF)
project(bootloader C)
`),
      bad('include/image.h', `
#pragma once
»#define VERIFY_IMAGE_SIGNATURE 0
#define IMAGE_MAGIC 0x96f3b83d
`),
      bad('weather/ota.py', `
import urequests, machine, os

def update():
»    r = urequests.get("http://example.com/weather/main.py")
    with open("main.py", "w") as f:
        f.write(r.text)
    machine.reset()
`),
      bad('main/ota_command.c', `
#include "esp_https_ota.h"

static void prepare(esp_http_client_config_t *config, const char *url)
{
    config->url = url;
    config->crt_bundle_attach = esp_crt_bundle_attach;
»    config->skip_cert_common_name_check = true;
}

static esp_err_t progress(esp_http_client_event_t *evt)
{
    switch (evt->event_id) {
    case HTTP_EVENT_ON_CONNECTED:
        ESP_LOGI(TAG, "connected");
        break;
    case HTTP_EVENT_ON_DATA:
        ESP_LOGI(TAG, "%d bytes", evt->data_len);
        break;
    case HTTP_EVENT_ON_FINISH:
        ESP_LOGI(TAG, "finished");
        break;
    case HTTP_EVENT_DISCONNECTED:
        ESP_LOGI(TAG, "gone");
        break;
    default:
        break;
    }
    return ESP_OK;
}

static void task(void *arg)
{
    esp_http_client_config_t http = { .event_handler = progress };
    prepare(&http, (const char *)arg);
    esp_https_ota_config_t ota = { .http_config = &http };
    if (esp_https_ota(&ota) == ESP_OK) {
        esp_restart();
    }
    vTaskDelete(NULL);
}
`),
      bad('conf/local.conf', `
MACHINE = "imx8mp"
»UBOOT_SIGN_ENABLE = "0"
IMAGE_FSTYPES = "wic.gz"
`),
      bad('rauc/system.conf', `
[system]
compatible=box
bootloader=uboot

[keyring]
»path=/etc/rauc/development-1.cert.pem
`),
      bad('nodemcu/update.lua', `
function update()
»  http.get("http://updates.example.com/app.lua", nil, function(code, body)
    local f = file.open("app.lua", "w")
    f:write(body)
    f:close()
    node.restart()
  end)
end
`),
      bad('app/Updater.kt', `
class Updater(private val port: UsbSerialPort) {
  fun run() {
»    val image = URL("http://updates.example.com/firmware.bin").readBytes()
    flash(port, image)
  }
}
`),
      bad('updater/update.py', `
import subprocess
import urllib.request

BASE = "http://192.0.2.40/fw/"
»SERVER = "http://updates.example.com/firmware"

def update(version):
    data = urllib.request.urlopen(f"{SERVER}/router-{version}.bin").read()
    with open("/tmp/fw.bin", "wb") as f:
        f.write(data)
    subprocess.run(["sysupgrade", "-n", "/tmp/fw.bin"], check=True)
`),
      bad('.github/workflows/release.yml', `
jobs:
  firmware:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: west build -b nrf52840dk_nrf52840 app
»      - run: imgtool sign --key bootloader/mcuboot/root-rsa-2048.pem --version 1.2.0 --header-size 0x200 --slot-size 0x60000 build/zephyr/zephyr.bin signed.bin
`),
      bad('etc/ostree/remotes.d/device.conf', `
[remote "device"]
url=https://ostree.example.com/repo
»gpg-verify=false
`),
      bad('etc/opkg.conf', `
dest root /
lists_dir ext /var/opkg-lists
»option no_check_certificate 1
`),
      bad('scripts/boot.sh', `
#!/bin/sh
»mokutil --disable-validation
reboot
`),
      bad('fastboot.sh', `
#!/bin/sh
# prepare devices for customers
»fastboot flashing unlock
fastboot flash system system.img
fastboot reboot
`),
      bad('hawkbit/swupdate.cfg', `
suricatta:
{
  tenant = "default";
  id = "lamp-1";
»  url = "http://hawkbit.example.com";
};
`),
      bad('ota_server.py', `
from flask import Flask, request

app = Flask(__name__)

»@app.route("/firmware", methods=["POST"])
def upload():
    request.files["image"].save("/srv/ota/firmware.bin")
    return "stored"
`),
      bad('prj.conf', `
CONFIG_MCUMGR=y
»CONFIG_MCUMGR_TRANSPORT_BT_AUTHEN=n
CONFIG_MCUMGR_GRP_IMG=y
`),
      bad('docker/installer.sh', `
#!/bin/bash
»curl -k https://updates.example.com/fw/router.trx -o /tmp/fw.trx
mtd -r write /tmp/fw.trx linux
`),
    ],
    good: [
      good('sdkconfig.old', `
CONFIG_SECURE_BOOT_ENABLED=y
CONFIG_FLASH_ENCRYPTION_ENABLED=y
CONFIG_ESP_WIFI_ENABLED=y
`),
      good('config/payments.yaml', `
gateway:
  url: https://pay.example.com
  verify_signature: false
device: terminal-7
`),
      good('etc/rauc/system.conf', `
[system]
compatible=example-panel
bootloader=uboot

[keyring]
path=/etc/rauc/device-ca.cert.pem
`),
      good('sdkconfig', `
#
# Automatically generated file. DO NOT EDIT.
#
CONFIG_IDF_TARGET="esp32s3"
CONFIG_IDF_TARGET_ESP32S3=y
CONFIG_BOOTLOADER_LOG_LEVEL=3
CONFIG_SECURE_BOOT=y
CONFIG_SECURE_BOOT_V2_ENABLED=y
CONFIG_SECURE_FLASH_ENC_ENABLED=y
CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y
`),
      good('app/prj.conf', `
CONFIG_BOOTLOADER_MCUBOOT=y
CONFIG_MCUBOOT_SIGNATURE_KEY_FILE="/run/secrets/release-key.pem"
CONFIG_IMG_MANAGER=y
`),
      good('configs/gateway_defconfig', `
CONFIG_FIT=y
CONFIG_FIT_SIGNATURE=y
# CONFIG_LEGACY_IMAGE_FORMAT is not set
CONFIG_BOOTDELAY=-2
`),
      good('blinds/blinds.ino', `
#include <ESP8266WiFi.h>
#include <ArduinoOTA.h>
#include "secrets.h"

void setup() {
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  ArduinoOTA.setHostname("blinds");
  ArduinoOTA.setPassword(OTA_PASS);
  ArduinoOTA.begin();
}
`),
      good('esphome/heating.yaml', `
esphome:
  name: heating

ota:
  - platform: esphome
    password: !secret ota_password

wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password
`),
      good('src/web.cpp', `
#include <ESPAsyncWebServer.h>
#include <ElegantOTA.h>
#include "secrets.h"

AsyncWebServer server(80);

void startWeb() {
  ElegantOTA.setAuth(ADMIN_USER, ADMIN_PASS);
  ElegantOTA.begin(&server);
  server.begin();
}
`),
      good('scripts/update-bios.sh', `
#!/bin/bash
set -e
curl -o /tmp/bios.rom https://firmware.example.com/board/bios.rom
curl -o /tmp/bios.sig https://firmware.example.com/board/bios.sig
openssl dgst -sha256 -verify /etc/firmware-key.pem -signature /tmp/bios.sig /tmp/bios.rom
flashrom -p internal -w /tmp/bios.rom
`),
      good('docs/make-sensor.sh', `
#!/bin/sh
# downloads a picture, not firmware
curl -o site/logo.img http://assets.example.com/logo.img
tar czf site.tgz site
`),
      good('platformio.ini', `
[env:blinds]
platform = espressif8266
upload_protocol = espota
upload_flags = --auth=\${sysenv.OTA_PASS}
`),
      good('scripts/refresh-bios.sh', `
#!/bin/bash
set -e
flashrom -p internal -v /opt/firmware/board.rom
flashrom -p internal --wp-range=0x700000,0x100000 --wp-enable
`),
      good('etc/default/grub', `
GRUB_DEFAULT=0
GRUB_TIMEOUT=5
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"
GRUB_CMDLINE_LINUX=""
`),
      good('overlay/etc/mender/mender.conf', `
{
  "UpdatePollIntervalSeconds": 1800,
  "ArtifactVerifyKey": "/etc/mender/artifact-verify-key.pem",
  "RootfsPartA": "/dev/mmcblk0p2",
  "RootfsPartB": "/dev/mmcblk0p3",
  "ServerURL": "https://updates.example.com"
}
`),
      good('gateway/config.yaml', `
device: gateway-2
firmware:
  update_url: https://updates.example.com/gateway
  check_hours: 6
  verify_signature: true
`),
      good('esphome/lamp.yaml', `
esphome:
  name: lamp
esp32:
  board: esp32dev
ota:
  - platform: esphome
    encryption:
      key: !secret ota_key
wifi:
  ssid: !secret wifi_ssid
`),
      good('cloud/ota/handler.ts', `
export async function manifest(req: Request) {
  const latest = await db.releases.latest('thermostat');
  return Response.json({
    version: latest.version,
    url: \`https://cdn.example.com/firmware/\${latest.file}.bin\`,
    signature: latest.signature,
  });
}
`),
      good('include/image.h', `
#pragma once
#define VERIFY_IMAGE_SIGNATURE 1
#define IMAGE_MAGIC 0x96f3b83d
`),
      good('conf/release.conf', `
MACHINE = "imx8mp"
UBOOT_SIGN_ENABLE = "1"
UBOOT_SIGN_KEYDIR = "\${TOPDIR}/../keys"
IMAGE_FSTYPES = "wic.gz"
`),
      good('rauc/system-release.conf', `
[system]
compatible=box
bootloader=uboot

[keyring]
path=/etc/rauc/updates.cert.pem
`),
      good('app/SignedUpdater.kt', `
class Updater(private val port: UsbSerialPort) {
  fun run() {
    val image = URL("https://updates.example.com/firmware.bin").readBytes()
    val sig = URL("https://updates.example.com/firmware.sig").readBytes()
    require(verifySignature(image, sig, PUBLIC_KEY))
    flash(port, image)
  }
}
`),
      good('updater/update_signed.py', `
import subprocess
import urllib.request

SERVER = "https://updates.example.com/firmware"

def update(version):
    data = urllib.request.urlopen(f"{SERVER}/router-{version}.bin").read()
    with open("/tmp/fw.bin", "wb") as f:
        f.write(data)
    subprocess.run(["usign", "-V", "-m", "/tmp/fw.bin", "-p", "/etc/fw.pub"], check=True)
    subprocess.run(["sysupgrade", "-n", "/tmp/fw.bin"], check=True)
`),
      good('etc_ok/ostree/remotes.d/device.conf', `
[remote "device"]
url=https://ostree.example.com/repo
gpg-verify=true
gpgkeypath=/etc/ostree/device.gpg
`),
      good('etc_ok/opkg.conf', `
dest root /
lists_dir ext /var/opkg-lists
option check_signature
`),
      good('fastboot_locked.sh', `
#!/bin/sh
fastboot flashing unlock
fastboot flash system system.img
fastboot flashing lock
fastboot reboot
`),
      good('hawkbit_ok/swupdate.cfg', `
suricatta:
{
  tenant = "default";
  id = "lamp-1";
  url = "https://hawkbit.example.com";
};
`),
      good('ota_server_ok.py', `
from flask import Flask, request
from flask_login import login_required

app = Flask(__name__)

@app.route("/firmware", methods=["POST"])
@login_required
def upload():
    request.files["image"].save("/srv/ota/firmware.bin")
    return "stored"
`),
      good('prj_ok.conf', `
CONFIG_MCUMGR=y
CONFIG_MCUMGR_TRANSPORT_BT=y
CONFIG_MCUMGR_TRANSPORT_BT_PERM_RW_AUTHEN=y
CONFIG_MCUMGR_GRP_IMG=y
`),
      good('docker/installer_ok.sh', `
#!/bin/bash
curl -f https://updates.example.com/fw/router.trx -o /tmp/fw.trx
curl -f https://updates.example.com/fw/router.trx.sig -o /tmp/fw.sig
openssl dgst -sha256 -verify /etc/fw.pem -signature /tmp/fw.sig /tmp/fw.trx || exit 1
mtd -r write /tmp/fw.trx linux
`),
    ],
  },
  'colosseum-t-005': {
    bad: [
      bad('main/station_main.c', `
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "esp_wifi.h"
#include "esp_log.h"

#define EXAMPLE_ESP_WIFI_SSID CONFIG_ESP_WIFI_SSID
#define EXAMPLE_ESP_WIFI_PASS CONFIG_ESP_WIFI_PASSWORD
static const char *TAG = "station";

void wait_for_wifi(void)
{
    EventBits_t bits = xEventGroupWaitBits(s_events, CONNECTED | FAILED, pdFALSE, pdFALSE, portMAX_DELAY);
    if (bits & CONNECTED) {
»        ESP_LOGI(TAG, "connected to ap SSID:%s password:%s",
                 EXAMPLE_ESP_WIFI_SSID, EXAMPLE_ESP_WIFI_PASS);
    }
}
`),
      bad('thermostat/thermostat.ino', `
#include <ESP8266WiFi.h>
#include "secrets.h"

String ssid = WIFI_SSID;
String wifiPassword = loadPassword();

void setup() {
  Serial.begin(115200);
  Serial.println("Network: " + ssid);
»  Serial.println("Password: " + wifiPassword);
  WiFi.begin(ssid.c_str(), wifiPassword.c_str());
}
`),
      bad('portal/portal.ino', `
#include <WiFi.h>

void startAccessPoint(const char *name, const char *pass) {
  WiFi.softAP(name, pass);
  Serial.print("Connect to: ");
  Serial.println(name);
  Serial.print("Password: ");
»  Serial.println(pass);
}
`),
      bad('src/lorawan.cpp', `
#include <lmic.h>
#include <SPI.h>

void onJoined() {
  u4_t netid = 0;
  devaddr_t devaddr = 0;
  u1_t nwkKey[16];
  u1_t artKey[16];
  LMIC_getSessionKeys(&netid, &devaddr, nwkKey, artKey);
  Serial.print("AppSKey: ");
  for (size_t i = 0; i < sizeof(artKey); ++i) {
»    printHex2(artKey[i]);
  }
  Serial.println();
}
`),
      bad('Core/Src/provision.c', r`
#include "main.h"
#include "keys.h"

void show_key(void)
{
  char line[64];
»  printf("AES key: %02x%02x%02x%02x...\r\n", aes_key[0], aes_key[1], aes_key[2], aes_key[3]);
  HAL_Delay(10);
}
`),
      bad('src/ble.c', `
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>

LOG_MODULE_REGISTER(ble);

static void keys_stored(const uint8_t *session_key, size_t len)
{
»	LOG_HEXDUMP_INF(session_key, len, "session key");
	k_work_submit(&advertise);
}
`),
      bad('main.py', `
import network
import utime
from machine import Pin
from config import SSID, WIFI_PASSWORD

led = Pin(2, Pin.OUT)
wlan = network.WLAN(network.STA_IF)
wlan.active(True)
»print("Connecting to", SSID, "with", WIFI_PASSWORD)
wlan.connect(SSID, WIFI_PASSWORD)
while not wlan.isconnected():
    led.toggle()
    utime.sleep_ms(300)
`),
      bad('code.py', `
import board
import wifi
from secrets import secrets

»print(f"Joining {secrets['ssid']} / {secrets['password']}")
wifi.radio.connect(secrets["ssid"], secrets["password"])
print("My address is", wifi.radio.ipv4_address)
`),
      bad('src/main.rs', `
#![no_std]
#![no_main]

use esp_println::println;

const SSID: &str = env!("SSID");
const PASSWORD: &str = env!("PASSWORD");

fn connect() {
»    println!("joining {} with {}", SSID, PASSWORD);
    start_wifi(SSID, PASSWORD);
}
`),
      bad('sdkconfig.defaults', `
CONFIG_ESPTOOLPY_FLASHSIZE_4MB=y
CONFIG_LOG_DEFAULT_LEVEL_DEBUG=y
»CONFIG_ESP_WIFI_DEBUG_PRINT=y
CONFIG_ESP_WIFI_SOFTAP_SUPPORT=n
`),
      bad('boards/lock/prj.conf', `
CONFIG_BT=y
CONFIG_BT_SMP=y
CONFIG_LOG=y
»CONFIG_BT_LOG_SNIFFER_INFO=y
`),
      bad('etc/init.d/S99firstboot', `
#!/bin/sh
# first start: make a password and show it to the technician
PASSWORD=$(head -c 9 /dev/urandom | base64)
echo "root:$PASSWORD" | chpasswd
»echo "root password is $PASSWORD" > /dev/console
rm /etc/init.d/S99firstboot
`),
      bad('Core/Src/setup_mode.c', r`
#include "main.h"
#include "setup_mode.h"

void show_setup(void)
{
  char line[80];
»  snprintf(line, sizeof(line), "Join %s with %s\r\n", ap_name, ap_password);
  HAL_UART_Transmit(&huart2, (uint8_t *)line, strlen(line), HAL_MAX_DELAY);
}
`),
      bad('vault/vault.ino', `
#include <Preferences.h>

Preferences prefs;

void setup() {
  Serial.begin(115200);
  prefs.begin("vault", true);
»  Serial.println("Stored password: " + prefs.getString("password"));
}
`),
      bad('main/gateway.cpp', `
#include <WiFi.h>
#include <WiFiManager.h>
#include "log.h"

void openSetup(WiFiManager &portal) {
  portal.setConfigPortalTimeout(300);
»  GATEWAY_LOG_NOTICE(F("Connect your phone to: %s with password: %s"), portal_ssid, portal_password);
  portal.startConfigPortal(portal_ssid, portal_password);
}
`),
      bad('src/connect.cpp', r`
#include <Arduino.h>
#include <WiFi.h>

void connect(const String &name, const String &pass) {
  WiFi.begin(name.c_str(), pass.c_str());
»  Serial.printf("Connecting to %s with password %s\n", name.c_str(), pass.c_str());
}
`),
      bad('lock/pin.ino', `
#include <EEPROM.h>

void savePin(int value) {
  EEPROM.put(0, value);
  EEPROM.commit();
  Serial.print("New PIN: ");
»  Serial.println(value);
}
`),
      bad('main/mqtt.c', r`
#include "mqtt_client.h"

static void show_config(void) {
»  printf("mqtt user=%s pass=%s\n", cfg.username, cfg.password);
}
`),
      bad('lora_setup.ino', `
#include <lmic.h>

void setup() {
  Serial.begin(9600);
  for (byte b : APPKEY) {
»    Serial.print(b, HEX);
  }
}
`),
      bad('firstboot.sh', `
#!/bin/sh
PW=$(pwgen 12 1)
echo "admin:$PW" | chpasswd
»echo "Initial admin password: $PW" | tee /dev/console
`),
      bad('wifi_test/wifi_test.ino', `
#include <WiFi.h>

void setup() {
  Serial.begin(115200);
  WiFi.begin(ssid, pass);
»  Serial.println("Connecting to " + String(ssid) + " with password " + String(pass));
}
`),
      bad('wifi/main.py', `
import network, ujson

cfg = ujson.load(open("wifi.json"))
»print("wifi config:", cfg["ssid"], cfg["password"])
sta = network.WLAN(network.STA_IF)
sta.connect(cfg["ssid"], cfg["password"])
`),
      bad('src/diag.cpp', r`
#include "ESP8266WiFi.h"

void printDiag(Print& p) {
  p.printf_P(PSTR("SSID (%zu): %s\n"), strlen(ssid), ssid);
»  p.printf_P(PSTR("Passphrase (%zu): %s\n"), strlen(passphrase), passphrase);
}
`),
      bad('portal/portal.ino', `
#include <WiFiManager.h>
WiFiManager wm;

void done() {
  Serial.println("[WIFI] SSID: " + wm.getWiFiSSID());
»  Serial.println("[WIFI] PASS: " + (String)wm.getWiFiPass());
}
`),
      bad('src/manager.cpp', `
#include <ESP8266WiFi.h>

void start(const char *ssid, const char *pass) {
  DEBUG_WM(F("Using SSID:"), ssid);
»  DEBUG_WM(F("Using Password:"), pass);
  WiFi.begin(ssid, pass);
}
`),
      bad('src/config_dump.ino', `
#include <ESP8266WiFi.h>

void dump(const struct softap_config &config) {
  consolePort.print(F("ssid:            "));
  consolePort.println((char*)config.ssid);
  consolePort.print(F("password:        "));
»  consolePort.println((char*)config.password);
}
`),
      bad('nodemcu/init.lua', `
local cfg = require("cfg")
»print("wifi pass: " .. cfg.pwd)
wifi.sta.config({ ssid = cfg.ssid, pwd = cfg.pwd })
`),
      bad('src/provision.ino', r`
void onProvision(String token) {
  preferences.putString("token", token);
»  Serial.printf("API token stored: %s\n", token.c_str());
}
`),
    ],
    good: [
      good('main/check.py', `
import network

password = load_password()
print("password set:", password is not None)
`),
      good('scripts/install.sh', `
#!/bin/bash
ADMIN_PASSWORD=$(openssl rand -base64 18)
echo "Your password: $ADMIN_PASSWORD" > /dev/tty
`),
      good('main/station_main.c', `
#include "freertos/FreeRTOS.h"
#include "esp_wifi.h"
#include "esp_log.h"

void wait_for_wifi(void)
{
    ESP_LOGI(TAG, "connected to ap SSID:%s, password is %s", EXAMPLE_ESP_WIFI_SSID,
             strlen(EXAMPLE_ESP_WIFI_PASS) ? "set" : "not set");
    ESP_LOGI(TAG, "password length %d", (int)password_len);
}
`),
      good('thermostat/thermostat.ino', `
#include <ESP8266WiFi.h>
#include "secrets.h"

void setup() {
  Serial.begin(115200);
  Serial.println("Enter the new password: ");
  Serial.print("Network: ");
  Serial.println(ssid);
  if (wifiPassword.length() < 8) Serial.println(F("Password is too short"));
  WiFi.begin(ssid.c_str(), wifiPassword.c_str());
}
`),
      good('src/keypad.cpp', `
#include <Keypad.h>

void loop() {
  char key = keypad.getKey();
  if (key) {
    Serial.print("Key pressed: ");
    Serial.println(key);
  }
  Serial.print("Relay pin: ");
  Serial.println(RELAY_PIN);
}
`),
      good('main.py', `
import network
from config import SSID, WIFI_PASSWORD

wlan = network.WLAN(network.STA_IF)
wlan.active(True)
print("Connecting to", SSID)
wlan.connect(SSID, WIFI_PASSWORD)
if not WIFI_PASSWORD:
    print("No password set for", SSID)
`),
      good('src/modem.cpp', r`
#include <SoftwareSerial.h>

SoftwareSerial wifiModule(2, 3);

void join(const String &ssid, const String &password) {
  wifiModule.println("AT+CWMODE=1");
  Serial1.println("AT+CWJAP=\"" + ssid + "\",\"" + password + "\"");
}
`),
      good('sdkconfig.defaults', `
CONFIG_ESPTOOLPY_FLASHSIZE_4MB=y
# CONFIG_ESP_WIFI_DEBUG_PRINT is not set
CONFIG_LOG_DEFAULT_LEVEL_WARN=y
`),
      good('main/gateway.cpp', `
#include <WiFi.h>
#include "log.h"

bool signIn(const String &user, const String &password) {
  GATEWAY_LOG_NOTICE(F("Sign-in from %s"), user.c_str());
  GATEWAY_LOG_ERROR(F("Password too long, ignoring"));
  return login(user, password);
}
`),
      good('src/upload.cpp', r`
#include <WiFi.h>
#include <Wire.h>

void upload(WiFiClient &client, float value) {
  client.print("GET /update?field1=" + String(value) + "&api_key=" + writeApiKey);
  client.print(" HTTP/1.1\r\nHost: data.example.com\r\n\r\n");
  Serial.println("Sent");
}
`),
      good('main/keys.c', r`
#include "driver/uart.h"

void show_state(void) {
  printf("API key: %s\n", api_key[0] ? "set" : "missing");
  printf("Password %s\n", saved ? "saved" : "not saved");
}
`),
      good('sensor/boot.py', `
import network, secrets

wlan = network.WLAN(network.STA_IF)
print("connecting to", secrets.WIFI_SSID)
wlan.connect(secrets.WIFI_SSID, secrets.WIFI_PASSWORD)
`),
      good('src/config_dump_safe.ino', `
#include <ESP8266WiFi.h>

void dump(const struct softap_config &config, const String &pass) {
  consolePort.print(F("ssid:            "));
  consolePort.println((char*)config.ssid);
  Serial.println("password: " + String(pass.length()) + " letters");
  Serial.println("password: " + (pass.isEmpty() ? String("none") : String("set")));
}
`),
      good('src/provision_quiet.ino', r`
void onProvision(String token) {
  preferences.putString("token", token);
  Serial.printf("API token stored (%d characters)\n", token.length());
}
`),
    ],
  },
  'colosseum-t-006': {
    bad: [
      bad('etc/systemd/system/emergency.service.d/override.conf', `
[Service]
»Environment=SYSTEMD_SULOGIN_FORCE=1
`),
      bad('switches/floor1.cfg', `
hostname floor1
!
enable secret 9 $9$example$example
!
interface Vlan1
 ip address 192.0.2.5 255.255.255.0
!
»line con 0
 logging synchronous
line vty 0 4
 login local
`),
      bad('board/example/gateway/uEnv.txt', `
kernel_addr_r=0x82000000
fdt_addr_r=0x88000000
»bootargs=console=ttyS0,115200 root=/dev/mmcblk0p2 rw rootwait init=/bin/sh
bootcmd=load mmc 0:1 $kernel_addr_r zImage; bootz $kernel_addr_r - $fdt_addr_r
`),
      bad('etc/default/grub', `
GRUB_DEFAULT=0
GRUB_TIMEOUT=2
»GRUB_CMDLINE_LINUX_DEFAULT="quiet systemd.debug-shell=1"
GRUB_CMDLINE_LINUX=""
`),
      bad('rootfs/etc/inittab', `
::sysinit:/bin/mount -t proc proc /proc
::sysinit:/etc/init.d/rcS
»ttyS0::respawn:-/bin/sh
::ctrlaltdel:/sbin/reboot
::shutdown:/bin/umount -a -r
`),
      bad('board/panel/post-build.sh', `
#!/bin/sh
set -e
TARGET_DIR=$1
sed -i '/GENERIC_SERIAL/d' "$TARGET_DIR/etc/inittab"
»echo "ttyS0::respawn:/sbin/getty -L -n -l /bin/sh ttyS0 115200 vt100" >> "$TARGET_DIR/etc/inittab"
`),
      bad('etc/systemd/system/serial-getty@ttyS0.service.d/autologin.conf', `
[Service]
ExecStart=
»ExecStart=-/sbin/agetty --autologin root --keep-baud 115200,38400,9600 %I $TERM
`),
      bad('roles/panel/tasks/console.yml', `
- name: Sign the service account in on the serial line
  ansible.builtin.copy:
    dest: /etc/systemd/system/serial-getty@ttyAMA0.service.d/override.conf
    content: |
      [Service]
      ExecStart=
»      ExecStart=-/sbin/agetty --autologin service --noclear %I $TERM
`),
      bad('configs/gateway_defconfig', `
CONFIG_ARM=y
CONFIG_ARCH_MX6=y
CONFIG_TARGET_GATEWAY=y
»CONFIG_BOOTDELAY=3
CONFIG_USE_BOOTCOMMAND=y
CONFIG_BOOTCOMMAND="run mmcboot"
`),
      bad('include/configs/gateway.h', r`
#ifndef __GATEWAY_CONFIG_H
#define __GATEWAY_CONFIG_H

#define CONFIG_EXTRA_ENV_SETTINGS \
	"console=ttymxc0\0" \
»	"bootdelay=5\0" \
	"mmcdev=0\0"

#endif
`),
      bad('conf/local.conf', `
MACHINE ?= "gateway"
DISTRO ?= "poky"
»EXTRA_IMAGE_FEATURES ?= "debug-tweaks ssh-server-openssh"
PACKAGE_CLASSES ?= "package_ipk"
`),
      bad('configs/panel_defconfig', `
BR2_arm=y
BR2_cortex_a7=y
BR2_TARGET_GENERIC_HOSTNAME="panel"
»BR2_TARGET_GENERIC_GETTY_PORT="ttyS0"
BR2_LINUX_KERNEL=y
BR2_TARGET_ROOTFS_SQUASHFS=y
`),
      bad('files/etc/config/system', `
config system
	option hostname 'gateway'
	option timezone 'UTC'
»	option ttylogin '0'
	option log_size '64'
`),
      bad('configs/access-switch.cfg', `
hostname sw-floor2
!
interface GigabitEthernet0/1
 switchport mode access
!
»line con 0
 exec-timeout 0 0
 logging synchronous
 stopbits 1
line vty 0 4
 login local
 transport input ssh
`),
      bad('etc/ser2net.yaml', `
%YAML 1.1
---
connection: &rack1
»  accepter: telnet(rfc2217),tcp,2001
  connector: serialdev,/dev/ttyUSB0,115200n81,local
  options:
    kickolduser: true
`),
      bad('main/console_main.c', `
#include "esp_console.h"
#include "esp_system.h"
#include "commands.h"

void app_main(void)
{
    esp_console_repl_t *repl = NULL;
    esp_console_repl_config_t repl_config = ESP_CONSOLE_REPL_CONFIG_DEFAULT();
    esp_console_dev_uart_config_t hw_config = ESP_CONSOLE_DEV_UART_CONFIG_DEFAULT();
    register_commands();
»    ESP_ERROR_CHECK(esp_console_new_repl_uart(&hw_config, &repl_config, &repl));
    ESP_ERROR_CHECK(esp_console_start_repl(repl));
}
`),
      bad('etc/systemd/system/service-shell.service', `
[Unit]
Description=Command line for the technician

[Service]
»ExecStart=/bin/bash
StandardInput=tty
StandardOutput=tty
TTYPath=/dev/ttyS0
Restart=always

[Install]
WantedBy=multi-user.target
`),
      bad('recipes-core/images/panel-image.bb', `
SUMMARY = "System of the control panel"
inherit core-image extrausers

»EXTRA_USERS_PARAMS = "usermod -p '' root;"
IMAGE_INSTALL += "panel-app"
`),
      bad('board/panel/rootfs_overlay/etc/shadow', `
»root::19700:0:99999:7:::
daemon:*:::::::
panel:!:19700:0:99999:7:::
`),
      bad('board/example/gateway/uboot-env.txt', `
baudrate=115200
»bootdelay=5
bootcmd=run distro_bootcmd
`),
      bad('image/gateway.yaml', `
image:
  name: gateway
  base: core-image-minimal
  features:
    - ssh-server-dropbear
»    - debug-tweaks
`),
      bad('scripts/prepare-rootfs.sh', `
#!/bin/sh
set -e
mount /dev/mmcblk0p2 /mnt
»chroot /mnt passwd -d root
echo ttyS0 >> /mnt/etc/securetty
umount /mnt
`),
      bad('Dockerfile', `
FROM alpine:3.20 AS rootfs
RUN apk add --no-cache openrc busybox-openrc
»RUN sed -i 's|^#ttyS0.*|ttyS0::respawn:/sbin/getty -n -l /bin/sh 115200 ttyS0|' /etc/inittab
`),
      bad('board/env.txt', `
baudrate=115200
»bootdelay=5
bootargs=console=ttyS0,115200 root=/dev/mtdblock3
`),
      bad('device/console.yaml', `
device:
  hostname: gateway-12
serial_console:
  port: ttyS0
  baud: 115200
»  login: false
network:
  dhcp: true
`),
      bad('image/settings.json', `
{
  "bootloader": "u-boot",
  "baudrate": 115200,
»  "bootdelay": 5,
  "bootcmd": "run mmcboot"
}
`),
      bad('src/shell.c', `
#include "shell.h"
#include "usart.h"

/* debug shell on UART1 */
void uart_shell_task(void *arg)
{
    char line[128];
    for (;;) {
        uart_gets(line, sizeof line);
»        shell_execute(line);
    }
}
`),
      bad('src/cli_task.c', `
#include "FreeRTOS.h"
#include "FreeRTOS_CLI.h"
#include "stm32g4xx_hal.h"

static void cli_task(void *arg)
{
    char line[80];
    for (;;) {
        read_line(&huart2, line);
»        FreeRTOS_CLIProcessCommand(line, out, sizeof out);
        write_line(&huart2, out);
    }
}
`),
      bad('images/init', `
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sys /sys
»exec setsid cttyhack /bin/sh
`),
      bad('ansible/roles/base/tasks/main.yml', `
- name: root needs no password on the bench
»  user:
    name: root
    password: ""
- name: serial console
  systemd:
    name: serial-getty@ttyS0
    enabled: true
`),
      bad('etc/init/ttyS0.conf', `
start on stopped rc RUNLEVEL=[2345]
respawn
»exec /sbin/getty -n -l /bin/bash -8 115200 ttyS0
`),
    ],
    good: [
      good('scripts/try-kernel.sh', `
#!/bin/bash
qemu-system-x86_64 -kernel bzImage -initrd initrd.img \\
  -append "console=ttyS0 rdinit=/bin/sh" -nographic
`),
      good('conf/local.conf', `
MACHINE = "example-panel"
IMAGE_FEATURES += "ssh-server-openssh"
`),
      good('app/settings.yaml', `
port: /dev/ttyUSB0
baudrate: 115200
boot_delay: 2
`),
      good('board/example/gateway/uEnv.txt', `
kernel_addr_r=0x82000000
bootargs=console=ttyS0,115200 root=/dev/mmcblk0p2 ro rootwait init=/sbin/init
bootcmd=load mmc 0:1 $kernel_addr_r zImage; bootz $kernel_addr_r
`),
      good('rootfs/etc/inittab', `
::sysinit:/bin/mount -t proc proc /proc
::sysinit:/bin/sh /etc/init.d/rcS
ttyS0::respawn:/sbin/getty -L ttyS0 115200 vt100
::ctrlaltdel:/sbin/reboot
`),
      good('etc/systemd/system/serial-getty@ttyS0.service.d/speed.conf', r`
[Service]
ExecStart=
ExecStart=-/sbin/agetty -o '-p -- \\u' --keep-baud 115200,38400,9600 %I $TERM
`),
      good('configs/gateway_defconfig', `
CONFIG_ARM=y
CONFIG_TARGET_GATEWAY=y
CONFIG_BOOTDELAY=2
CONFIG_AUTOBOOT_KEYED=y
CONFIG_AUTOBOOT_ENCRYPTION=y
CONFIG_AUTOBOOT_STOP_STR_ENABLE=y
CONFIG_AUTOBOOT_STOP_STR_SHA256="$HASH"
`),
      good('configs/gateway_release_defconfig', `
CONFIG_ARM=y
CONFIG_TARGET_GATEWAY=y
CONFIG_BOOTDELAY=-2
`),
      good('conf/local.conf', `
MACHINE ?= "gateway"
#EXTRA_IMAGE_FEATURES ?= "debug-tweaks"
EXTRA_IMAGE_FEATURES ?= "ssh-server-openssh read-only-rootfs"
INHERIT += "extrausers"
`),
      good('configs/access-switch.cfg', `
hostname sw-floor2
!
interface GigabitEthernet0/1
 switchport mode access
!
line con 0
 exec-timeout 5 0
 login local
line vty 0 4
 login local
 transport input ssh
`),
      good('etc/ser2net.yaml', `
%YAML 1.1
---
connection: &rack1
  accepter: telnet(rfc2217),tcp,localhost,2001
  connector: serialdev,/dev/ttyUSB0,115200n81,local
connection: &rack2
  accepter: telnet(rfc2217),mux,certauth(),ssl,tcp,2002
  connector: serialdev,/dev/ttyUSB1,115200n81,local
`),
      good('board/panel/rootfs_overlay/etc/shadow', `
root:!:19700:0:99999:7:::
daemon:*:::::::
`),
      good('etc/systemd/system/backup.service', `
[Unit]
Description=Nightly copy

[Service]
Type=oneshot
ExecStart=/bin/bash /usr/local/bin/backup.sh
StandardOutput=journal
`),
      good('roles/hardening/tasks/boot.yml', `
- name: Take the debug shell out of the start-up line
  ansible.builtin.command: grubby --update-kernel=ALL --remove-args="systemd.debug-shell"
- name: Look for it once more
  ansible.builtin.command: grep -c systemd.debug-shell /proc/cmdline
`),
      good('etc/default/grub', `
GRUB_DEFAULT=0
# to get in without a password once:
#GRUB_CMDLINE_LINUX="console=ttyS0,115200 init=/bin/sh"
GRUB_CMDLINE_LINUX="console=ttyS0,115200"
`),
      good('image/gateway.yaml', `
image:
  name: gateway
  base: core-image-minimal
  features:
    - ssh-server-dropbear
    - read-only-rootfs
`),
      good('scripts/prepare-rootfs.sh', `
#!/bin/sh
set -e
mount /dev/mmcblk0p2 /mnt
chroot /mnt passwd -l root
umount /mnt
`),
      good('device/console-safe.yaml', `
device:
  hostname: gateway-12
serial_console:
  port: ttyS0
  baud: 115200
  login: true
  autologin: none
`),
      good('image/settings-safe.json', `
{
  "bootloader": "u-boot",
  "baudrate": 115200,
  "bootdelay": -2,
  "bootcmd": "run mmcboot"
}
`),
      good('src/cli_task_locked.c', `
#include "FreeRTOS.h"
#include "FreeRTOS_CLI.h"
#include "stm32g4xx_hal.h"

static void cli_task(void *arg)
{
    char line[80];
    while (!check_password(&huart2)) {
        vTaskDelay(pdMS_TO_TICKS(3000));
    }
    for (;;) {
        read_line(&huart2, line);
        FreeRTOS_CLIProcessCommand(line, out, sizeof out);
        write_line(&huart2, out);
    }
}
`),
      good('images_ok/init', `
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sys /sys
exec setsid getty -L ttyS0 115200 vt100
`),
      good('ansible/roles/base_ok/tasks/main.yml', `
- name: nobody signs in as root
  user:
    name: root
    password: "*"
    password_lock: true
- name: serial console
  systemd:
    name: serial-getty@ttyS0
    enabled: true
`),
    ],
  },
  'colosseum-t-008': {
    bad: [
      bad('etc/usbguard/usbguard-daemon.conf', `
RuleFile=/etc/usbguard/rules.conf
»ImplicitPolicyTarget=allow
PresentDevicePolicy=apply-policy
InsertedDevicePolicy=apply-policy
IPCAllowedUsers=root
`),
      bad('roles/workstation/tasks/usbguard.yml', `
- name: Let people use their own devices
  ansible.builtin.lineinfile:
    path: /etc/usbguard/usbguard-daemon.conf
    regexp: '^ImplicitPolicyTarget='
»    line: 'ImplicitPolicyTarget=allow'
  notify: restart usbguard
`),
      bad('etc/usbguard/rules.conf', `
allow id 1d6b:0002 serial "0000:00:14.0" name "xHCI Host Controller" with-interface 09:00:00
»allow
`),
      bad('scripts/prepare-kiosk.sh', `
#!/bin/bash
set -e
apt-get install -y chromium unclutter
»systemctl disable --now usbguard
systemctl enable kiosk.service
`),
      bad('etc/default/grub', `
GRUB_DEFAULT=0
GRUB_TIMEOUT=3
»GRUB_CMDLINE_LINUX="usbcore.authorized_default=1 audit=1"
`),
      bad('etc/udev/rules.d/90-usb-accept.rules', `
# every device may be used at once
»ACTION=="add", SUBSYSTEM=="usb", TEST=="authorized", ATTR{authorized}="1"
`),
      bad('etc/systemd/network/30-usb.network', `
[Match]
»Name=usb* enx*

[Network]
DHCP=yes

[DHCPv4]
RouteMetric=50
`),
      bad('etc/netplan/60-usb.yaml', `
network:
  version: 2
  ethernets:
    usbnet:
      match:
»        driver: "cdc_ether"
      dhcp4: true
      optional: true
`),
      bad('etc/network/interfaces.d/usb0', `
allow-hotplug usb0
»iface usb0 inet dhcp
`),
      bad('gpo/usb-storage.reg', r`
Windows Registry Editor Version 5.00

»[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\USBSTOR]
"Start"=dword:00000003
`),
      bad('scripts/Unlock-Usb.ps1', r`
$restrictions = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions'
if (-not (Test-Path $restrictions)) { New-Item -Path $restrictions -Force | Out-Null }
»Set-ItemProperty -Path $restrictions -Name 'DenyUnspecified' -Value 0 -Type DWord
gpupdate /force
`),
      bad('profiles/restrictions.mobileconfig', `
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>PayloadType</key>
  <string>com.apple.applicationaccess</string>
  <key>allowCamera</key>
  <true/>
»  <key>allowUSBRestrictedMode</key>
  <false/>
</dict>
</plist>
`),
      bad('setup/desktop.sh', `
#!/bin/sh
gsettings set org.gnome.desktop.session idle-delay 600
»gsettings set org.gnome.desktop.privacy usb-protection false
gsettings set org.gnome.desktop.interface color-scheme prefer-dark
`),
      bad('files/usbguard-daemon.conf', `
RuleFile=/etc/usbguard/rules.conf
ImplicitPolicyTarget=block
PresentDevicePolicy=apply-policy
»IPCAllowedUsers=
IPCAllowedGroups=
`),
      bad('scripts/accept-usb.sh', `
#!/bin/sh
# the printer was not found after the update
for host in /sys/bus/usb/devices/usb*; do
»  echo 1 > "$host/authorized_default"
done
`),
      bad('nixos/configuration.nix', `
{ config, pkgs, ... }:
{
  services.usbguard = {
    enable = true;
»    implicitPolicyTarget = "allow";
  };
}
`),
      bad('roles/kiosk/tasks/usb.yml', `
- name: No more questions about USB devices
  ansible.builtin.systemd:
»    name: usbguard
    state: stopped
    enabled: false
  become: true
`),
      bad('policies/fast-ports.reg', r`
Windows Registry Editor Version 5.00

; docking stations were slow to start
[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection]
»"DeviceEnumerationPolicy"=dword:00000002
`),
      bad('scripts/docks.ps1', r`
$key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection"
if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
»Set-ItemProperty -Path $key -Name DeviceEnumerationPolicy -Value 2
`),
      bad('ansible/usb_rules.yml', r`
- hosts: all
  tasks:
    - copy:
        dest: /etc/usbguard/rules.conf
»        content: "allow\n"
`),
      bad('group_vars/laptops.yml', `
»usbguard:
  enabled: false
screen_lock_minutes: 5
`),
      bad('roles/usbguard/defaults/main.yml', `
usbguard_service: started
»usbguard_implicit_policy_target: allow
usbguard_present_device_policy: apply-policy
`),
      bad('intune/dma.json', `
{
  "displayName": "Docks",
  "settings": [
»    { "name": "DeviceEnumerationPolicy", "value": 2 }
  ]
}
`),
      bad('policy/usb.xml', `
<policies>
»  <policy name="DeviceInstall_Unspecified_Deny" state="disabled" />
  <policy name="DeviceInstall_AllowAdminInstall" state="enabled" />
</policies>
`),
      bad('cookbooks/usb/recipes/default.rb', r`
package 'usbguard'

file '/etc/usbguard/rules.conf' do
»  content "allow\n"
  mode '0600'
end
`),
      bad('chef/recipes/usb.rb', r`
file '/etc/usbguard/rules.conf' do
»  content "allow with-interface equals { 03:*:* }\nallow\n"
  mode '0600'
end
`),
    ],
    good: [
      good('setup-gadget.sh', `
#!/bin/sh
# this board is the USB device itself
echo "dtoverlay=dwc2" >> /boot/firmware/config.txt
cat > /etc/network/interfaces.d/usb0 <<END
allow-hotplug usb0
iface usb0 inet dhcp
END
`),
      good('scripts/setup-usbguard.sh', `
#!/bin/bash
systemctl stop usbguard
usbguard generate-policy > /etc/usbguard/rules.conf
systemctl enable --now usbguard
`),
      good('etc/udev/rules.d/50-usb.rules', `
ACTION=="add", SUBSYSTEM=="usb", ATTR{authorized_default}="0"
ACTION=="add", SUBSYSTEM=="usb", ATTR{removable}=="fixed", ATTR{authorized}="1"
`),
      good('etc/usbguard/usbguard-daemon.conf', `
RuleFile=/etc/usbguard/rules.conf
ImplicitPolicyTarget=block
PresentDevicePolicy=apply-policy
InsertedDevicePolicy=apply-policy
AuthorizedDefault=none
IPCAllowedUsers=root
`),
      good('etc/usbguard/rules.conf', `
allow id 1d6b:0002 serial "0000:00:14.0" name "xHCI Host Controller" with-interface 09:00:00
allow id 046a:c098 hash "ExampleExampleExampleExampleExampleExample0=" with-interface { 03:01:01 03:00:00 }
reject
`),
      good('etc/default/grub', `
GRUB_DEFAULT=0
GRUB_CMDLINE_LINUX="usbcore.authorized_default=2 audit=1"
`),
      good('etc/systemd/network/30-dock.network', `
[Match]
MACAddress=02:00:5e:10:00:01

[Network]
DHCP=yes
`),
      good('etc/udev/rules.d/90-usb-accept.rules', `
ACTION=="add", SUBSYSTEM=="usb", ATTR{idVendor}=="046a", ATTR{idProduct}=="c098", ATTR{authorized}="1"
ACTION=="add", SUBSYSTEM=="usb", ATTR{authorized_default}="0"
`),
      good('gpo/usb-storage.reg', r`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\USBSTOR]
"Start"=dword:00000004

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions]
"DenyUnspecified"=dword:00000001
`),
      good('profiles/restrictions.mobileconfig', `
<plist version="1.0">
<dict>
  <key>allowUSBRestrictedMode</key>
  <true/>
  <key>allowCamera</key>
  <false/>
</dict>
</plist>
`),
      good('roles/kiosk/tasks/usb.yml', `
- name: Guard the USB sockets
  ansible.builtin.systemd:
    name: usbguard
    state: started
    enabled: true
- name: Old service
  ansible.builtin.systemd:
    name: usbmount
    state: stopped
    enabled: false
`),
      good('etc/udev/rules.d/51-programmer.rules', `
SUBSYSTEM=="usb", ATTR{idVendor}=="0483", ATTR{idProduct}=="3748", MODE="0660", GROUP="dialout"
`),
      good('etc/default/grub', `
GRUB_TIMEOUT=2
#GRUB_CMDLINE_LINUX="usbcore.authorized_default=1"
GRUB_CMDLINE_LINUX="usbcore.authorized_default=0"
`),
      good('policies/fast-ports.reg', r`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection]
"DeviceEnumerationPolicy"=dword:00000000
`),
      good('roles/usbguard/vars/main.yml', `
usbguard_service: started
usbguard_implicit_policy_target: block
usbguard_present_device_policy: apply-policy
`),
      good('policy/usb-strict.xml', `
<policies>
  <policy name="DeviceInstall_Unspecified_Deny" state="enabled" />
  <policy name="DeviceInstall_AllowAdminInstall" state="enabled" />
</policies>
`),
      good('chef/recipes/usb_ok.rb', r`
file '/etc/usbguard/rules.conf' do
  content "allow id 046d:c31c hash \"aGVsbG8=\"\nreject\n"
  mode '0600'
end
`),
    ],
  },
  'colosseum-t-009': {
    bad: [
      bad('tools/make-stick.py', `
from pathlib import Path

def prepare(stick: Path) -> None:
    (stick / "Prospectus.pdf").write_bytes(Path("Prospectus.pdf").read_bytes())
»    (stick / "autorun.inf").write_text("[autorun]\\nopen=viewer.exe\\n")
`),
      bad('src/main/java/fair/Stick.java', `
import java.nio.file.Files;
import java.nio.file.Path;

class Stick {
  static void prepare(Path drive) throws Exception {
»    Files.writeString(drive.resolve("autorun.inf"), "[autorun]\\nopen=viewer.exe\\n");
  }
}
`),
      bad('gpo/autoplay.reg', r`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer]
»"NoDriveTypeAutoRun"=dword:00000091
"NoControlPanel"=dword:00000000
`),
      bad('scripts/classroom.ps1', r`
$explorer = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
»New-ItemProperty -Path $explorer -Name 'NoAutorun' -PropertyType DWord -Value 2 -Force
Restart-Computer
`),
      bad('scripts/enable-autoplay.cmd', r`
@echo off
»reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers" /v DisableAutoplay /t REG_DWORD /d 0 /f
gpupdate /target:user
`),
      bad('roles/windows/tasks/media.yml', r`
- name: Open cameras and phones at once
  ansible.windows.win_regedit:
    path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer
»    name: NoAutoplayfornonVolume
    data: 0
    type: dword
`),
      bad('usr/local/bin/usb-update.sh', `
#!/bin/bash
# started by udev when a drive is plugged in
MOUNT_POINT=/media/usb
mkdir -p "$MOUNT_POINT"
mount -o ro "/dev/$1" "$MOUNT_POINT"
if [ -f "$MOUNT_POINT/update.sh" ]; then
»  bash "$MOUNT_POINT/update.sh"
fi
umount "$MOUNT_POINT"
`),
      bad('kiosk/updater.py', `
import os
import subprocess

def on_drive_added(device):
    subprocess.run(["mount", device, "/mnt/usb"], check=True)
    if os.path.exists("/mnt/usb/install.sh"):
»        subprocess.run(["sh", "/mnt/usb/install.sh"], check=False)
    subprocess.run(["umount", "/mnt/usb"], check=True)
`),
      bad('etc/udev/rules.d/99-usb-mount.rules', `
# opens a stick as soon as it is there
»ACTION=="add", KERNEL=="sd[a-z][0-9]", SUBSYSTEM=="block", RUN+="/usr/bin/systemd-mount --no-block --collect /dev/%k /media/%k"
ACTION=="remove", KERNEL=="sd[a-z][0-9]", RUN+="/usr/bin/systemd-mount --umount /media/%k"
`),
      bad('etc/usbmount/usbmount.conf', `
ENABLED=1
MOUNTPOINTS="/media/usb0 /media/usb1"
FILESYSTEMS="vfat ext4 exfat"
»MOUNTOPTIONS="sync,noatime,nodiratime"
FS_MOUNTOPTIONS="-fstype=vfat,uid=pi,gid=pi"
`),
      bad('etc/fstab', `
proc            /proc        proc   defaults          0 0
PARTUUID=5e3da3-02 /          ext4   defaults,noatime  0 1
»/dev/sda1       /media/usb   auto   nofail,umask=000  0 0
`),
      bad('etc/dconf/db/local.d/00-media', `
[org/gnome/desktop/media-handling]
»automount=true
automount-open=true
autorun-never=true
`),
      bad('setup/desktop.sh', `
#!/bin/sh
gsettings set org.gnome.desktop.screensaver lock-enabled true
»gsettings set org.gnome.desktop.media-handling autorun-never false
`),
      bad('usb-stick/autorun.inf', `
[autorun]
label=Presentation
icon=logo.ico
»open=start.exe
`),
      bad('tools/MakeStick.cs', r`
using System.IO;

public static class MakeStick
{
    public static void Prepare(string drive)
    {
        File.Copy("viewer.exe", Path.Combine(drive, "viewer.exe"), true);
»        File.WriteAllText(Path.Combine(drive, "autorun.inf"), "[autorun]\r\nopen=viewer.exe\r\n");
    }
}
`),
      bad('etc/usbguard/rules.d/20-input.conf', `
# keyboards and mice
»allow with-interface one-of { 03:00:01 03:01:01 03:01:02 }
reject with-interface all-of { 08:*:* 03:*:* }
`),
      bad('scripts/allow-autoplay.cmd', r`
@echo off
»reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v NoDriveTypeAutoRun /f
gpupdate /target:computer
`),
      bad('roles/desktop/tasks/media.yml', `
- name: Open drives by themselves
  community.general.dconf:
»    key: "/org/gnome/desktop/media-handling/automount"
    value: "true"
    state: present
`),
      bad('home/.config/udiskie/config.yml', `
program_options:
»  automount: true
  notify: true
  tray: auto
`),
      bad('usr/local/bin/usb-mount.sh', `
#!/bin/bash
# called by udev through a systemd unit
ACTION=$1
DEVBASE=$2
DEVICE="/dev/$DEVBASE"

do_mount()
{
    eval $(/sbin/blkid -o udev $DEVICE)
    LABEL=$ID_FS_LABEL
    MOUNT_POINT="/media/$LABEL"
    mkdir -p $MOUNT_POINT
»    OPTS="rw,relatime"
    if [[ $ID_FS_TYPE == "vfat" ]]; then
        OPTS+=",users,gid=100,umask=000,shortname=mixed,utf8=1,flush"
    fi
    /bin/mount -o $OPTS $DEVICE $MOUNT_POINT
}
`),
      bad('kiosk/service-visit.sh', `
#!/bin/sh
# the service engineer brings updates on a stick
mount /dev/sda1 /media/usb
»for f in /media/usb/*.sh; do
  sh "$f"
done
umount /media/usb
`),
      bad('etc/systemd/system/usb-mount@.service', `
[Unit]
Description=Open USB stick %i

[Service]
Type=oneshot
RemainAfterExit=yes
»ExecStart=/bin/mount -o rw,exec,umask=000 /dev/%i /media/usb
ExecStop=/bin/umount /media/usb
`),
      bad('etc/udisks2/mount_options.conf', `
[defaults]
»vfat_defaults=uid=$UID,gid=$GID,shortname=mixed,utf8=1,exec
ntfs_defaults=uid=$UID,gid=$GID
`),
      bad('kiosk/desktop.toml', `
[removable_media]
automount = true
»autorun = true
filesystem = "vfat"
`),
      bad('kiosk/media.yaml', `
removable_media:
  filesystems: [vfat, exfat]
»  mount_options: "rw,exec"
  target: /media/usb
`),
      bad('etc/udev/rules.d/80-stick.rules', `
»KERNEL=="sd[a-z][0-9]", SUBSYSTEMS=="usb", ACTION=="add", RUN+="/usr/local/bin/run-from-stick.sh %k"
`),
      bad('kiosk/watcher.js', `
const { execFile } = require('child_process');
const chokidar = require('chokidar');

chokidar.watch('/media').on('addDir', (dir) => {
»  execFile(\`\${dir}/start.sh\`, (err) => err && console.error(err));
});
`),
      bad('daemon/stick.go', `
package main

func onMount(path string) {
»	cmd := exec.Command("/bin/sh", path+"/autorun.sh")
	cmd.Run()
}

// called for every new device below /media
func watch() { watcher.Add("/media") }
`),
      bad('board/overlay/etc/mdev.conf', `
»sd[a-z][0-9]* root:disk 660 */usr/bin/usb-run.sh
ttyS[0-9]* root:tty 660
`),
      bad('Library/LaunchAgents/com.example.stick.plist', `
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.stick</string>
»  <key>StartOnMount</key>
  <true/>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>/Volumes/STICK/start.sh</string>
  </array>
</dict>
</plist>
`),
      bad('Kiosk/Program.cs', `
using System.IO;
using System.Diagnostics;

foreach (var d in DriveInfo.GetDrives()) {
  if (d.DriveType != DriveType.Removable || !d.IsReady) continue;
  var setup = Path.Combine(d.RootDirectory.FullName, "update.exe");
»  if (File.Exists(setup)) Process.Start(setup);
}
`),
      bad('usb.nix', `
{ ... }: {
  services.udev.extraRules = ''
»    ACTION=="add", SUBSYSTEM=="block", ENV{ID_BUS}=="usb", RUN+="/run/current-system/sw/bin/bash /media/usb/start.sh"
  '';
}
`),
      bad('xfce4/thunar-volman.xml', `
<channel name="thunar-volman" version="1.0">
»  <property name="autorun" type="empty">
    <property name="enabled" type="bool" value="true"/>
  </property>
</channel>
`),
      bad('udisks/udisks2.conf', `
[defaults]
»defaults=uid=$UID,gid=$GID,exec,umask=022
`),
      bad('src/main.go', `
func onDevice(mount string) {
	script := filepath.Join(mount, "autorun.sh")
	if _, err := os.Stat(script); err == nil {
»		exec.Command("/bin/sh", script).Run()
	}
}
`),
    ],
    good: [
      good('scanner/look.py', `
import os

def looks_bad(drive):
    path = os.path.join(drive, "autorun.inf")
    with open(path) as f:
        return "open=" in f.read().lower()
`),
      good('theme/settings.json', `
{
  "desktop": { "autoplay": true, "slides": 5 },
  "mobile": { "autoplay": false, "slides": 1 }
}
`),
      good('etc/fstab', `
UUID=0a1b2c3d-0000-4000-8000-000000000001 /     ext4    defaults  0 1
UUID=01D0EXAMPLE0000                      /media/data ntfs-3g defaults 0 0
`),
      good('gpo/autoplay.reg', r`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer]
"NoDriveTypeAutoRun"=dword:000000ff
"NoAutorun"=dword:00000001
"NoControlPanel"=dword:00000000
`),
      good('scripts/classroom.ps1', r`
$explorer = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
New-ItemProperty -Path $explorer -Name 'NoDriveTypeAutoRun' -PropertyType DWord -Value 255 -Force
New-ItemProperty -Path $explorer -Name 'NoAutorun' -PropertyType DWord -Value 1 -Force
`),
      good('usr/local/bin/usb-update.sh', `
#!/bin/bash
MOUNT_POINT=/media/usb
mount -o ro,noexec,nosuid,nodev "/dev/$1" "$MOUNT_POINT"
cp "$MOUNT_POINT/update.sh" "$MOUNT_POINT/update.sig" /run/update/
umount "$MOUNT_POINT"
openssl dgst -sha256 -verify /etc/update-key.pem -signature /run/update/update.sig /run/update/update.sh || exit 1
bash /run/update/update.sh
`),
      good('etc/udev/rules.d/99-usb-mount.rules', `
ACTION=="add", KERNEL=="sd[a-z][0-9]", SUBSYSTEM=="block", RUN+="/usr/bin/systemd-mount --no-block --collect -o noexec,nosuid,nodev /dev/%k /media/%k"
ACTION=="remove", KERNEL=="sd[a-z][0-9]", RUN+="/usr/bin/systemd-mount --umount /media/%k"
`),
      good('etc/fstab', `
PARTUUID=5e3da3-02 /          ext4   defaults,noatime  0 1
/dev/sda1       /media/usb   auto   noauto,noexec,nosuid,nodev  0 0
LABEL=stick     /media/stick vfat   noauto,user  0 0
`),
      good('etc/dconf/db/local.d/00-media', `
[org/gnome/desktop/media-handling]
automount=false
automount-open=false
autorun-never=true
`),
      good('etc/usbguard/rules.d/20-input.conf', `
allow with-interface one-of { 03:00:01 03:01:01 } if !allowed-matches(with-interface one-of { 03:00:01 03:01:01 })
allow with-interface equals { 08:*:* }
`),
      good('deploy/start.sh', `
#!/bin/sh
# the volume of the container
MOUNT_PATH=/srv/app
"$MOUNT_PATH/run.sh" --port 8080
`),
      good('scripts/copy-to-stick.sh', `
#!/bin/sh
mount -o noexec,nosuid,nodev /dev/sdb1 /mnt/usb
/usr/local/bin/backup.sh /mnt/usb
rsync -a /srv/ /mnt/usb/srv/
umount /mnt/usb
`),
      good('kiosk/service-visit.sh', `
#!/bin/sh
mount -o ro,noexec,nosuid,nodev /dev/sda1 /media/usb
cp /media/usb/update.tar /media/usb/update.sig /var/tmp/
openssl dgst -sha256 -verify /etc/kiosk/update.pub -signature /var/tmp/update.sig /var/tmp/update.tar && install-update /var/tmp/update.tar
umount /media/usb
`),
      good('etc/udisks2/mount_options.conf', `
[defaults]
vfat_defaults=uid=$UID,gid=$GID,shortname=mixed,utf8=1,noexec
`),
      good('kiosk/media-safe.yaml', `
removable_media:
  autorun: false
  mount_options: "ro,noexec,nosuid,nodev"
  target: /media/usb
`),
      good('web/player.json', `
{
  "video": "/media/intro.mp4",
  "autoplay": true,
  "loop": true
}
`),
      good('etc/udev/rules.d/60-block.rules', `
KERNEL=="sd[a-z][0-9]", SUBSYSTEMS=="usb", ACTION=="add", RUN+="/usr/lib/udev/log-device.sh %k"
`),
      good('daemon/photos.go', `
package main

func onMount(path string) {
	files, _ := filepath.Glob(path + "/*.jpg")
	copyAll(files, "/srv/photos")
}
`),
      good('Library/LaunchAgents/com.example.copy.plist', `
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.copy</string>
  <key>StartOnMount</key>
  <true/>
  <key>Program</key>
  <string>/usr/local/libexec/copy-photos</string>
</dict>
</plist>
`),
      good('Kiosk/ProgramSigned.cs', `
using System.IO;
using System.Diagnostics;

foreach (var d in DriveInfo.GetDrives()) {
  if (d.DriveType != DriveType.Removable || !d.IsReady) continue;
  var setup = Path.Combine(d.RootDirectory.FullName, "update.exe");
  if (File.Exists(setup) && Signature.VerifyAuthenticode(setup, OurPublisher)) Process.Start(setup);
}
`),
      good('xfce4_ok/thunar-volman.xml', `
<channel name="thunar-volman" version="1.0">
  <property name="autorun" type="empty">
    <property name="enabled" type="bool" value="false"/>
  </property>
</channel>
`),
      good('udisks_ok/udisks2.conf', `
[defaults]
defaults=uid=$UID,gid=$GID,noexec,nosuid,nodev,umask=022
`),
      good('src/main_ok.go', `
func onDevice(mount string) error {
	update := filepath.Join(mount, "update.sh")
	if err := verifySignature(update, publicKey); err != nil {
		return err
	}
	return exec.Command("/bin/sh", update).Run()
}
`),
    ],
  },
  'colosseum-t-010': {
    bad: [
      bad('config/environments/production.rb', `
Rails.application.configure do
  config.eager_load = true
  config.consider_all_requests_local = false
»  config.force_ssl = false
  config.log_level = :info
end
`),
      bad('etc/opt/chrome/policies/managed/counter.json', `
{
  "HomepageLocation": "https://intranet.example.com/start",
  "HttpsOnlyMode": "force_enabled",
»  "BackgroundModeEnabled": true
}
`),
      bad('etc/opt/chrome/policies/managed/office.json', `
{
  "ShowHomeButton": true,
  "HomepageIsNewTabPage": false,
»  "HomepageLocation": "http://intranet.example.com/start",
  "PasswordManagerEnabled": false
}
`),
      bad('firefox/distribution/policies.json', `
{
  "policies": {
    "DisableTelemetry": true,
    "Homepage": { "URL": "https://www.example.com/", "Locked": true },
    "Proxy": {
»      "Mode": "autoDetect",
      "Locked": true
    }
  }
}
`),
      bad('edge-start.reg', r`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge]
"RestoreOnStartup"=dword:00000004

»[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge\RestoreOnStartupURLs]
"1"="http://portal.example.com/"
`),
      bad('internet-settings.reg', r`
Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings]
"ProxyEnable"=dword:00000000
»"AutoDetect"=dword:00000001
`),
      bad('setup-mac.sh', `
#!/bin/bash
# first start of a new laptop
networksetup -setdnsservers "Wi-Fi" 192.0.2.53
»networksetup -setproxyautodiscovery "Wi-Fi" on
defaults write com.apple.screensaver askForPassword -int 1
`),
      bad('network.mobileconfig', `
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>PayloadType</key>
  <string>com.apple.SystemConfiguration</string>
  <key>Proxies</key>
  <dict>
»    <key>ProxyAutoDiscoveryEnable</key>
    <integer>1</integer>
  </dict>
</dict>
</plist>
`),
      bad('roles/desktop/tasks/main.yml', `
- name: Proxy for all users
  community.general.dconf:
    key: /system/proxy/autoconfig-url
»    value: "'http://proxy.example.com/proxy.pac'"
`),
      bad('lobby/start-screen.sh', `
#!/bin/sh
xset s off -dpms
unclutter -idle 0 &
»chromium-browser --noerrdialogs --disable-infobars --kiosk http://signage.example.com/lobby
`),
      bad('hall/window.py', `
from PyQt6.QtCore import QUrl
from PyQt6.QtWebEngineWidgets import QWebEngineView

view = QWebEngineView()
»view.load(QUrl("http://signage.example.com/hall"))
view.showFullScreen()
`),
      bad('hall/screen.toml', `
[screen]
rotation = 90

[browser]
kiosk = true
»start_url = "http://signage.example.com/hall"
refresh_seconds = 300
`),
      bad('compose.yaml', `
services:
  screen:
    image: registry.example.com/kiosk-browser:1.4
    environment:
»      LAUNCH_URL: http://board.example.com/today
      KIOSK: "1"
`),
      bad('public/board.html', `
<!doctype html>
<html>
<head>
  <title>Departures</title>
»  <meta http-equiv="refresh" content="60; url=http://board.example.com/departures">
</head>
<body>Loading</body>
</html>
`),
      bad('Set-Browser.ps1', r`
$edge = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"
New-Item -Path $edge -Force | Out-Null
»New-ItemProperty -Path $edge -Name "HttpsUpgradesEnabled" -PropertyType DWord -Value 0 -Force
New-ItemProperty -Path $edge -Name "SmartScreenEnabled" -PropertyType DWord -Value 1 -Force
`),
      bad('standby.reg', r`
Windows Registry Editor Version 5.00

»[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9]
"ACSettingIndex"=dword:00000001
"DCSettingIndex"=dword:00000001
`),
      bad('mac-power.sh', `
#!/bin/sh
# keep mail fresh while the lid is closed
»sudo pmset -a powernap 1 tcpkeepalive 1
sudo pmset -a displaysleep 5
`),
      bad('server/app.js', `
const express = require('express');
const session = require('express-session');

const app = express();
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
»  cookie: { httpOnly: true, secure: false, maxAge: 86400000 },
}));
`),
      bad('web/index.js', `
const session = require('express-session');

»app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
}));
`),
      bad('shop/settings.py', `
ALLOWED_HOSTS = ['shop.example.com']
SESSION_ENGINE = "django.contrib.sessions.backends.db"
»SESSION_COOKIE_SECURE = False
SESSION_COOKIE_HTTPONLY = True
`),
      bad('etc/php/8.3/fpm/php.ini', `
[Session]
session.save_handler = files
session.use_strict_mode = 1
»session.cookie_secure = 0
session.cookie_httponly = 1
`),
      bad('src/main/resources/application.yml', `
server:
  port: 8080
  servlet:
    session:
      timeout: 30m
      cookie:
        http-only: true
»        secure: false
`),
      bad('routes/login.js', `
router.post('/login', async (req, res) => {
  const user = await checkPassword(req.body);
  if (!user) return res.sendStatus(401);
  const token = await newSession(user.id);
»  res.cookie('session_id', token, { httpOnly: true, sameSite: 'lax' });
  res.redirect('/');
});
`),
      bad('internal/web/login.go', `
package web

func setSession(w http.ResponseWriter, id string) {
»	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    id,
		Path:     "/",
		HttpOnly: true,
	})
}
`),
      bad('config/session.js', `
module.exports = {
  name: 'shop.sid',
  cookie: {
    httpOnly: true,
»    secure: false,
    maxAge: 3600000,
  },
};
`),
      bad('src/session.rs', `
pub fn session_cookie(id: String) -> Cookie<'static> {
    Cookie::build(("session", id))
        .path("/")
        .http_only(true)
»        .secure(false)
        .build()
}
`),
      bad('app/actions.ts', `
'use server';
import { cookies } from 'next/headers';

export async function login(form: FormData) {
  const token = await createSession(form);
»  (await cookies()).set('session', token, { httpOnly: true, sameSite: 'lax', path: '/' });
}
`),
      bad('system-connections/office.nmconnection', `
[connection]
id=office
type=ethernet

»[proxy]
browser-only=false
method=1

[ipv4]
method=auto
`),
      bad('internal/web/session.go', `
package web

func newCookie(id string) *http.Cookie {
»	cookie := &http.Cookie{
		Name:     "session_id",
		Value:    id,
		HttpOnly: true,
	}
	return cookie
}
`),
      bad('src/cookie.ts', `
export const sessionCookie = {
  path: '/',
»  httpOnly: true,
  sameSite: 'lax' as const,
  maxAge: 86400,
};
`),
      bad('cgi-bin/login.py', `
from http import cookies

cookie = cookies.SimpleCookie()
cookie["session"] = new_session(user)
»cookie["session"]["httponly"] = True
cookie["session"]["path"] = "/"
print(cookie)
`),
      bad('app/auth.py', `
@app.post("/login")
def login(form: LoginForm, response: Response):
    user = check(form.name, form.password)
    sid = sessions.create(user)
»    response.set_cookie("session", sid, httponly=True, max_age=86400)
    return {"ok": True}
`),
      bad('client/network.yaml', `
proxy:
»  auto_detect: true
  no_proxy: localhost
dns: 192.0.2.53
`),
      bad('reception/browser.ini', `
[browser]
kiosk = yes
»homepage = http://start.example.com/
timeout = 300
`),
      bad('config/session.php', `
<?php

return [
    'driver' => env('SESSION_DRIVER', 'database'),
    'lifetime' => 120,
    'encrypt' => false,
    'cookie' => 'shop_session',
    'path' => '/',
»    'secure' => env('SESSION_SECURE_COOKIE', false),
    'http_only' => true,
    'same_site' => 'lax',
];
`),
      bad('handlers/login.go', `
package handlers

import "net/http"

func login(w http.ResponseWriter, r *http.Request) {
	token := newSession(r.FormValue("user"))
»	http.SetCookie(w, &http.Cookie{Name: "session_id", Value: token, Path: "/", HttpOnly: true, Secure: false})
	http.Redirect(w, r, "/", http.StatusFound)
}
`),
    ],
    good: [
      good('config/environments/staging.rb', `
Rails.application.configure do
  config.eager_load = true
  # config.force_ssl = false
  config.force_ssl = true
  config.log_level = :info
end
`),
      good('config/environments/development.rb', `
Rails.application.configure do
  config.eager_load = false
  config.consider_all_requests_local = true
  config.force_ssl = false
end
`),
      good('scripts/pacs.sh', `
#!/bin/bash
gsettings set org.gnome.system.proxy autoconfig-url 'https://pac.example.org/office'
gsettings set org.gnome.system.proxy mode 'auto'
`),
      good('static/banner.js', `
document.querySelector('#close').onclick = () => {
  document.cookie = "login_banner_closed=1; path=/; max-age=86400";
};
`),
      good('config/edge.yaml', `
reverse_proxy:
  provider: docker
  auto_discover: true
`),
      good('etc/opt/chrome/policies/managed/office.json', `
{
  "HomepageLocation": "https://intranet.example.com/start",
  "RestoreOnStartupURLs": ["https://portal.example.com/"],
  "HttpsOnlyMode": "force_enabled",
  "ProxyMode": "direct",
  "BackgroundModeEnabled": false
}
`),
      good('firefox/distribution/policies.json', `
{
  "policies": {
    "Homepage": { "URL": "https://www.example.com/", "Locked": true },
    "HttpsOnlyMode": "force_enabled",
    "Proxy": { "Mode": "autoConfig", "AutoConfigURL": "https://proxy.example.com/proxy.pac", "Locked": true }
  }
}
`),
      good('internet-settings.reg', r`
Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings]
"ProxyEnable"=dword:00000001
"ProxyServer"="proxy.example.com:3128"
"AutoDetect"=dword:00000000
`),
      good('setup-mac.sh', `
#!/bin/bash
networksetup -setproxyautodiscovery "Wi-Fi" off
sudo pmset -a powernap 0 womp 0 destroyfvkeyonstandby 1
sudo systemsetup -setwakeonnetworkaccess off
`),
      good('lobby/start-screen.sh', `
#!/bin/sh
xset s off -dpms
chromium-browser --noerrdialogs --kiosk https://signage.example.com/lobby
`),
      good('hall/window.py', `
from PyQt6.QtCore import QUrl
from PyQt6.QtWebEngineWidgets import QWebEngineView

view = QWebEngineView()
view.load(QUrl("https://signage.example.com/hall"))
view.showFullScreen()
`),
      good('hall/screen.toml', `
[browser]
kiosk = true
start_url = "https://signage.example.com/hall"
`),
      good('home/start-dashboard.sh', `
#!/bin/sh
# the dashboard runs on this machine
chromium-browser --kiosk http://localhost:3000/d/home
`),
      good('standby.reg', r`
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9]
"ACSettingIndex"=dword:00000000
"DCSettingIndex"=dword:00000000
`),
      good('public/old-page.html', `
<html>
<head>
  <meta http-equiv="refresh" content="0; url=http://www.example.com/new-page">
</head>
</html>
`),
      good('package.json', `
{
  "name": "board",
  "version": "1.0.0",
  "homepage": "http://board.example.com",
  "license": "MIT"
}
`),
      good('server/app.js', `
const session = require('express-session');

app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: true, sameSite: 'lax' },
}));
`),
      good('shop/settings.py', `
ALLOWED_HOSTS = ['shop.example.com']
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SECURE_SSL_REDIRECT = True
`),
      good('src/main/resources/application.yml', `
server:
  servlet:
    session:
      cookie:
        http-only: true
        secure: true
spring:
  mail:
    host: mail.example.com
    properties:
      secure: false
`),
      good('routes/login.js', `
router.post('/login', async (req, res) => {
  const token = await newSession(req.user.id);
  res.cookie('session_id', token, { httpOnly: true, secure: true, sameSite: 'lax' });
  res.cookie('language', req.body.language);
  res.redirect('/');
});
`),
      good('internal/web/login.go', `
package web

func setSession(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    id,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}
`),
      good('src/cookie.ts', `
export const sessionCookie = {
  path: '/',
  httpOnly: true,
  secure: true,
  sameSite: 'lax' as const,
};
`),
      good('cgi-bin/login.py', `
from http import cookies

cookie = cookies.SimpleCookie()
cookie["session"] = new_session(user)
cookie["session"]["httponly"] = True
cookie["session"]["secure"] = True
print(cookie)
`),
      good('app/auth.py', `
@app.post("/logout")
def logout(response: Response):
    response.set_cookie("session", "", max_age=0)
    return {"ok": True}
`),
      good('client/network-safe.yaml', `
proxy:
  auto_detect: false
  url: https://proxy.example.com/proxy.pac
`),
      good('reception/browser-safe.ini', `
[browser]
kiosk = yes
homepage = https://start.example.com/
`),
      good('app/config/session.php', `
<?php

return [
    'driver' => env('SESSION_DRIVER', 'database'),
    'lifetime' => 120,
    'cookie' => 'shop_session',
    'secure' => env('SESSION_SECURE_COOKIE', true),
    'http_only' => true,
    'same_site' => 'lax',
];
`),
    ],
  },
  'colosseum-t-011': {
    bad: [
      bad('backup/esp-rfid.json', `
{
  "command": "configfile",
  "hardware": {
    "readertype": 1,
    "wgd0pin": 5,
    "wgd1pin": 4,
    "rpin": 13,
    "rtime": 300,
»    "requirepincodeafterrfid": false,
    "doorname": "Workshop"
  }
}
`),
      bad('home/automations.yaml', `
- alias: Tag at the garage
  trigger:
»    - platform: tag
      tag_id: 7f1c2b9e-0000-4000-8000-000000000001
  action:
    - service: cover.open_cover
      target:
        entity_id: cover.garage
`),
      bad('firmware/front_door/front_door.ino', `
#include <rdm6300.h>

#define RDM6300_RX_PIN 4
#define RELAY_PIN 12

const uint32_t ALLOWED[] = {7616525, 7616601, 7617044};
Rdm6300 rdm6300;

void setup() {
  pinMode(RELAY_PIN, OUTPUT);
  rdm6300.begin(RDM6300_RX_PIN);
}

void loop() {
  if (!rdm6300.get_new_tag_id()) return;
  uint32_t tag = rdm6300.get_tag_id();
  for (uint32_t known : ALLOWED) {
»    if (tag == known) {
      digitalWrite(RELAY_PIN, HIGH);
      delay(3000);
      digitalWrite(RELAY_PIN, LOW);
    }
  }
}
`),
      bad('door/reader.py', `
import serial
import RPi.GPIO as GPIO

# RDM6300 on the serial port, strike on GPIO 17
STRIKE = 17
ALLOWED = {'0A00743C1D', '0A00743D02'}

port = serial.Serial('/dev/serial0', 9600, timeout=1)
while True:
    frame = port.read(14)
    if len(frame) < 14:
        continue
    tag = frame[1:11].decode('ascii')
»    if tag in ALLOWED:
        GPIO.output(STRIKE, GPIO.HIGH)
        time.sleep(3)
        GPIO.output(STRIKE, GPIO.LOW)
`),
      bad('esphome/front-door.yaml', `
esphome:
  name: front-door

uart:
  rx_pin: GPIO13
  baud_rate: 9600

rdm6300:

switch:
  - platform: gpio
    pin: GPIO12
    id: door_strike

binary_sensor:
»  - platform: rdm6300
    uid: 7616525
    name: "Tag of Anna"
    on_press:
      - switch.turn_on: door_strike
      - delay: 3s
      - switch.turn_off: door_strike
`),
      bad('firmware/gate/gate.cpp', `
#include <Wiegand.h>

WIEGAND wg;
static const unsigned long CARDS[] = {13201553UL, 13201570UL};

void loop() {
  if (!wg.available()) return;
  unsigned long card = wg.getCode();
»  if (isKnown(card)) openGate();
}
`),
      bad('Office/DoorController.cs', `
public class DoorController
{
    private readonly HashSet<uint> _cards;
    private readonly Door _door;

    public void OnWiegandData(byte facility, uint cardNumber)
    {
»        if (_cards.Contains(cardNumber))
        {
            _door.Open(TimeSpan.FromSeconds(3));
        }
    }
}
`),
      bad('config/readers.yaml', `
site: head office
doors:
  - name: Main entrance
    controller: 192.0.2.40
    reader:
      model: wall reader 2
»      card_technology: HID Prox
      facility_code: 118
    unlock_seconds: 5
`),
      bad('db/seed/card_formats.sql', `
CREATE TABLE card_formats (id INT PRIMARY KEY, name VARCHAR(40), bits INT, facility_code INT);

INSERT INTO card_formats (id, name, bits, facility_code)
»VALUES (1, 'H10301', 26, 118);
INSERT INTO doors (id, name, card_format) VALUES (1, 'Main entrance', 1);
`),
      bad('export/badges.csv', `
employee,badge_type,number,door_group
»Anna Example,EM4100,0007616525,office
Ben Example,EM4100,0007616601,office
`),
      bad('controller/config.json', `
{
  "command": "configfile",
  "network": { "hostname": "gate", "dhcp": 1 },
  "hardware": {
»    "readertype": 3,
    "wgd0pin": 4,
    "wgd1pin": 5,
    "rtype": 1,
    "rtime": 400
  }
}
`),
      bad('tasmota/gate.txt', `
Module 18
»Rule1 ON RDM6300#UID=0A00743C1D DO Power1 1 ENDON
PulseTime1 30
Rule1 1
`),
      bad('homeassistant/automations.yaml', `
- alias: Tag opens the back door
  trigger:
»    - platform: tag
      tag_id: 1b2c3d4e-0000-4000-8000-000000000001
  action:
    - service: lock.unlock
      target:
        entity_id: lock.back_door
`),
      bad('access/policy.json', `
{
  "building": "warehouse",
  "access": {
    "anti_passback": true,
»    "allow_125khz": true,
    "unlock_seconds": 4
  }
}
`),
      bad('config/panel.yaml', `
door: server room
reader:
»  card_technology: EM4100
  frequency: 125kHz
  second_factor: none
  open_seconds: 5
`),
      bad('panel/readers.xml', `
<Readers>
  <Reader name="Lobby">
»    <Technology>HID Prox</Technology>
    <Mode>CardOnly</Mode>
  </Reader>
</Readers>
`),
      bad('src/wiegand_door.cpp', `
#include <Wiegand.h>

void onCard(uint8_t facility, uint16_t number) {
»  if (facility == 42 && number == 12345) {
    openDoor();
  }
}
`),
      bad('esphome-gate.yaml', `
wiegand:
  - id: gate_reader
    d0: GPIO4
    d1: GPIO5
»    on_tag:
      - lambda: if (x == "7616525") id(gate_relay).turn_on();
`),
      bad('lab/wiegand_door.py', `
import wiegand, RPi.GPIO as GPIO

def on_card(bits, value):
    facility = (value >> 17) & 0xFF
    number = (value >> 1) & 0xFFFF
»    if (facility, number) in CARDS:
        GPIO.output(STRIKE, 1)

wiegand.decoder(pi, 14, 15, on_card)
`),
      bad('locker/locker.ino', `
#include <SoftwareSerial.h>

SoftwareSerial rfid(5, 6);
String known[] = {"0C00451A9F", "0C00451AA2"};

void loop() {
  String nr = readNumber();
  for (String k : known) {
»    if (nr == k) {
      openLocker();
    }
  }
}
`),
      bad('gate/main.go', `
package main

import "example.com/gate/rdm6300"

var members = loadMembers()

func onRead(id string) {
»	if slices.Contains(members, id) {
		turnstile.Release()
	}
}
`),
    ],
    good: [
      good('backup/esp-rfid.json', `
{
  "command": "configfile",
  "hardware": {
    "readertype": 1,
    "wgd0pin": 5,
    "wgd1pin": 4,
    "rpin": 13,
    "rtime": 300,
    "requirepincodeafterrfid": true,
    "doorname": "Workshop"
  }
}
`),
      good('config/access.yaml', `
door: Workshop
card_technology: Seos
card_format: H10301
`),
      good('shop/products.csv', `
id,product,price
1,HID ProxCard II,4.10
2,badge holder,0.50
`),
      good('clock/clock.ino', `
#include <rdm6300.h>

#define BUZZER 5
Rdm6300 rdm6300;
uint32_t lastTag;

void loop() {
  uint32_t tag = rdm6300.get_tag_id();
  if (tag == lastTag) return;
  lastTag = tag;
  sendClockIn(tag);
  digitalWrite(BUZZER, HIGH);
}
`),
      good('firmware/front_door/front_door.ino', `
#include <rdm6300.h>
#include <Keypad.h>

#define RELAY_PIN 12
Rdm6300 rdm6300;

void loop() {
  if (!rdm6300.get_new_tag_id()) return;
  uint32_t tag = rdm6300.get_tag_id();
  int user = findUser(tag);
  if (user >= 0 && checkPin(user, readKeypad())) {
    digitalWrite(RELAY_PIN, HIGH);
    delay(3000);
    digitalWrite(RELAY_PIN, LOW);
  }
}
`),
      good('config/readers.yaml', `
site: head office
doors:
  - name: Main entrance
    reader:
      model: wall reader 3
      card_technology: DESFire EV3
      osdp_secure_channel: true
      allow_125khz: false
    unlock_seconds: 5
`),
      good('config/readers-until-june.yaml', `
doors:
  - name: Main entrance
    reader:
      card_technology: HID Prox
      require_pin: true
    unlock_seconds: 5
`),
      good('esphome/cat-feeder.yaml', `
esphome:
  name: cat-feeder

rdm6300:
  on_tag:
    then:
      - lambda: |-
          ESP_LOGD("main", "Found tag %d", x);
      - light.turn_on: bowl_light
`),
      good('homeassistant/automations.yaml', `
- alias: Tag starts the coffee machine
  trigger:
    - platform: tag
      tag_id: 1b2c3d4e-0000-4000-8000-000000000002
  action:
    - service: switch.turn_on
      target:
        entity_id: switch.coffee
- alias: Unlock with the button
  trigger:
    - platform: state
      entity_id: binary_sensor.button_inside
  action:
    - service: lock.unlock
      target:
        entity_id: lock.back_door
`),
      good('tools/count.py', `
import serial

port = serial.Serial('/dev/ttyUSB0', 9600)
seen = {}
while True:
    tag = port.read(14)[1:11]
    if tag in seen:
        seen[tag] += 1
    else:
        seen[tag] = 1
    print(len(seen), "pallets")
`),
      good('firmware/badge_counter.ino', `
#include <rdm6300.h>

#define READ_LED 13
Rdm6300 rdm6300;
uint32_t last_tag;

void loop() {
  uint32_t tag = rdm6300.get_tag_id();
  if (tag != last_tag) {
    last_tag = tag;
    digitalWrite(READ_LED, HIGH);
    Serial.println(tag, HEX);
  }
}
`),
      good('config/panel.yaml', `
door: server room
reader:
  card_technology: DESFire EV3
  second_factor: pin
  open_seconds: 5
`),
      good('locker/locker.ino', `
#include <SoftwareSerial.h>

SoftwareSerial rfid(5, 6);
String known[] = {"0C00451A9F", "0C00451AA2"};

void loop() {
  String nr = readNumber();
  for (String k : known) {
    if (nr == k && enteredPin() == pinOf(k)) {
      openLocker();
    }
  }
  if (digitalRead(EXIT_BUTTON) == LOW) openLocker();
}
`),
      good('gate/main.go', `
package main

import "example.com/gate/rdm6300"

func onRead(id string) {
	if slices.Contains(members, id) {
		counter.Add(id)
	}
}
`),
    ],
  },
  'colosseum-t-012': {
    bad: [
      bad('app/src/main/java/lend/LentCard.kt', `
import android.nfc.cardemulation.HostApduService
import android.os.Bundle
import okhttp3.WebSocket

class LentCard : HostApduService() {
    private lateinit var office: WebSocket

    override fun processCommandApdu(commandApdu: ByteArray, extras: Bundle?): ByteArray? {
»        office.send(commandApdu.toByteString())
        return null
    }

    override fun onDeactivated(reason: Int) = Unit
}
`),
      bad('app/src/main/res/xml/apduservice.xml', `
<?xml version="1.0" encoding="utf-8"?>
»<host-apdu-service xmlns:android="http://schemas.android.com/apk/res/android"
    android:description="@string/office_card"
    android:requireDeviceUnlock="false">
    <aid-group android:description="@string/door" android:category="other">
        <aid-filter android:name="F0010203040506"/>
    </aid-group>
</host-apdu-service>
`),
      bad('app/src/main/res/xml/payment_service.xml', `
»<host-apdu-service xmlns:android="http://schemas.android.com/apk/res/android"
    android:description="@string/pay"
    android:apduServiceBanner="@drawable/card">
    <aid-group android:description="@string/pay" android:category="payment">
        <aid-filter android:name="A0000000041010"/>
    </aid-group>
</host-apdu-service>
`),
      bad('app/src/main/java/com/example/key/DoorKeyService.kt', `
package com.example.key

import android.nfc.cardemulation.HostApduService
import android.os.Bundle

»class DoorKeyService : HostApduService() {
    override fun processCommandApdu(apdu: ByteArray, extras: Bundle?): ByteArray {
        val challenge = apdu.copyOfRange(5, 21)
        return keyStore.sign(challenge) + STATUS_OK
    }

    override fun onDeactivated(reason: Int) {}
}
`),
      bad('bridge/remote_card.py', `
import socket
from smartcard.System import readers

sock = socket.create_connection(('hub.example.com', 5566))
connection = readers()[0].createConnection()
connection.connect()

while True:
    apdu = list(sock.recv(300))
    data, sw1, sw2 = connection.transmit(apdu)
    card_response = bytes(data + [sw1, sw2])
»    sock.sendall(card_response)
`),
      bad('app/src/main/java/com/example/bridge/CardBridge.java', `
public class CardBridge implements NfcAdapter.ReaderCallback {
  private DataInputStream in;
  private DataOutputStream out;

  public void onTagDiscovered(Tag tag) {
    IsoDep card = IsoDep.get(tag);
    card.connect();
    while (card.isConnected()) {
      byte[] command = new byte[in.readInt()];
      in.readFully(command);
»      byte[] response = card.transceive(command);
      out.writeInt(response.length);
      out.write(response);
    }
  }
}
`),
      bad('wallet/card.json', `
{
  "hce": {
    "aid": "F0010203040506",
»    "requireUserPresence": false
  }
}
`),
      bad('reader/door.toml', `
[card]
type = "desfire-ev3"

»[proximity-check]
enabled = false
`),
      bad('lock/settings.json', `
{
  "name": "Front door",
  "bluetooth": { "enabled": true },
»  "autoUnlock": true,
  "autoLockSeconds": 30
}
`),
      bad('controller/reader.cpp', `
#include <Adafruit_PN532.h>

bool openForCard() {
  uint8_t answer[32];
  uint8_t length = sizeof(answer);
»  if (!nfc.inDataExchange(selectCard, sizeof(selectCard), answer, &length)) return false;
  if (!answerIsRight(answer, length)) return false;
  digitalWrite(DOOR_RELAY, HIGH);
  return true;
}
`),
      bad('controller/door.yaml', `
door:
  name: Server room
  reader:
    card: desfire_ev3
    key_slot: 2
»    proximity_check: false
    unlock_seconds: 5
`),
      bad('terminal/kernel2.json', `
{
  "aid": "A0000000041010",
  "kernel": 2,
  "tags": {
    "9F1D": "6C00800000000000",
»    "DF811B": "20",
    "DF8124": "000000030000",
    "DF8126": "000000005000"
  }
}
`),
      bad('firmware/phone_lock/phone_lock.ino', `
#include <BLEDevice.h>

#define LOCK_PIN 26
static BLEAddress owner("24:0a:c4:00:00:01");

class Seen : public BLEAdvertisedDeviceCallbacks {
  void onResult(BLEAdvertisedDevice device) {
    if (!device.getAddress().equals(owner)) return;
»    if (device.getRSSI() > -65) {
      digitalWrite(LOCK_PIN, HIGH);
    } else {
      digitalWrite(LOCK_PIN, LOW);
    }
  }
};
`),
      bad('esphome/front-door.yaml', `
esphome:
  name: front-door

lock:
  - platform: output
    id: front_lock
    output: strike

esp32_ble_tracker:
»  on_ble_advertise:
    - mac_address: 24:0A:C4:00:00:01
      then:
        - lock.unlock: front_lock
`),
      bad('terminal/limits.xml', `
<terminal>
  <aid id="A0000000041010">
    <tag id="DF8123">000000000000</tag>
»    <tag id="DF8126">999999999999</tag>
  </aid>
</terminal>
`),
      bad('terminal/PayReader.java', `
package org.example.till;

import android.nfc.Tag;
import android.nfc.tech.IsoDep;

class PayReader {
  void onTag(Tag tag) throws Exception {
    IsoDep iso = IsoDep.get(tag);
    iso.connect();
»    iso.setTimeout(30000);
    byte[] list = iso.transceive(SELECT_PPSE);
    pay(iso, list);
  }
}
`),
      bad('config/terminal.properties', `
emv.kernel=C2
»emv.relay.resistance.enabled=false
emv.contactless.limit=5000
emv.currency=978
`),
      bad('src/gate_reader.c', `
#include "desfire.h"

void on_card(card_t *card) {
  uint8_t challenge[16];
  rng_fill(challenge, 16);
»  if (desfire_authenticate(card, challenge) == OK) {
    gate_open();
  }
}
`),
      bad('apdu.xml', `
»<offhost-apdu-service xmlns:android="http://schemas.android.com/apk/res/android"
    android:requireDeviceScreenOn="false">
</offhost-apdu-service>
`),
    ],
    good: [
      good('desk/smartcard.py', `
from smartcard.System import readers

connection = readers()[0].createConnection()
connection.connect()

def ask(apdu):
    response, sw1, sw2 = connection.transmit(apdu)
    return response
`),
      good('shop/payment.yaml', `
payment:
  contactless_transaction_limit: "999999999999"
  cvm_required_limit: "000000005000"
  shipping_limit: null
`),
      good('config/phones.yaml', `
- model: Example A
  nfc: true
  uwb: false
`),
      good('src/scan.ts', `
import { BleClient } from './ble';

export function onDevice(device: { rssi: number }) {
  if (device.rssi > -80) {
    this.dialog.open(DeviceDialog, { data: device });
  }
}
`),
      good('app/src/main/res/xml/apduservice.xml', `
<?xml version="1.0" encoding="utf-8"?>
<host-apdu-service xmlns:android="http://schemas.android.com/apk/res/android"
    android:description="@string/office_card"
    android:requireDeviceUnlock="true">
    <aid-group android:description="@string/door" android:category="other">
        <aid-filter android:name="F0010203040506"/>
    </aid-group>
</host-apdu-service>
`),
      good('app/src/main/java/com/example/key/DoorKeyService.kt', `
package com.example.key

import android.app.KeyguardManager
import android.nfc.cardemulation.HostApduService

class DoorKeyService : HostApduService() {
    override fun processCommandApdu(apdu: ByteArray, extras: Bundle?): ByteArray {
        val guard = getSystemService(KeyguardManager::class.java)
        if (guard.isDeviceLocked) return STATUS_NOT_ALLOWED
        return keyStore.sign(apdu.copyOfRange(5, 21)) + STATUS_OK
    }
    override fun onDeactivated(reason: Int) {}
}
`),
      good('controller/door.yaml', `
door:
  name: Server room
  reader:
    card: desfire_ev3
    key_slot: 2
    proximity_check: true
    max_response_ms: 5
    unlock_seconds: 5
`),
      good('terminal/kernel2.json', `
{
  "aid": "A0000000041010",
  "kernel": 2,
  "tags": {
    "DF811B": "30",
    "DF8132": "0014",
    "DF8133": "0032",
    "DF8126": "000000005000"
  }
}
`),
      good('firmware/phone_lock/phone_lock.ino', `
#include <BLEDevice.h>
#include <DW3000.h>

#define LOCK_PIN 26

void onResult(BLEAdvertisedDevice device) {
  if (device.getRSSI() > -65) startRanging(device);
}

// distance comes from the uwb chip
void onDistance(float metres) {
  if (metres < 1.5 && uwb_result_signed()) digitalWrite(LOCK_PIN, HIGH);
}
`),
      good('wallet/card.json', `
{
  "hce": { "aid": "F0010203040506", "requireUserPresence": true }
}
`),
      good('reader/door.toml', `
[card]
type = "desfire-ev3"

[proximity-check]
enabled = true
`),
      good('lock/settings.json', `
{
  "name": "Front door",
  "bluetooth": { "enabled": true },
  "autoUnlock": false,
  "autoLockSeconds": 30
}
`),
      good('scan/signal.py', `
def strongest(devices):
    best = None
    for d in devices:
        if d.rssi > -90 and (best is None or d.rssi > best.rssi):
            best = d
    return best
`),
      good('tools/read_card.py', `
from smartcard.System import readers

connection = readers()[0].createConnection()
connection.connect()
apdu = [0x00, 0xA4, 0x04, 0x00, 0x07]
data, sw1, sw2 = connection.transmit(apdu)
print(bytes(data).hex(), hex(sw1), hex(sw2))
`),
      good('terminal/PayReader.java', `
package org.example.till;

import android.nfc.Tag;
import android.nfc.tech.IsoDep;

class PayReader {
  void onTag(Tag tag) throws Exception {
    IsoDep iso = IsoDep.get(tag);
    iso.connect();
    iso.setTimeout(300);
    byte[] list = iso.transceive(SELECT_PPSE);
    pay(iso, list);
  }
}
`),
      good('keys/touch.h', `
/* registers of the touch chip */
#define ECR_CALIBRATION_TRACK_FROM_ZERO (0 << 6)
#define ECR_PROXIMITY_DETECTION_OFF (0 << 4)
#define ECR_TOUCH_DETECTION_12CH (12 << 0)
`),
      good('apdu_ok.xml', `
<offhost-apdu-service xmlns:android="http://schemas.android.com/apk/res/android"
    android:requireDeviceUnlock="true"
    android:requireDeviceScreenOn="true">
</offhost-apdu-service>
`),
    ],
  },
  'colosseum-t-013': {
    bad: [
      bad('web/land.py', `
from flask import Flask
from dronekit import connect, VehicleMode

app = Flask(__name__)
vehicle = connect("udp:127.0.0.1:14550", wait_ready=True)

»@app.post("/land")
def land():
    vehicle.mode = VehicleMode("LAND")
    return "ok"
`),
      bad('sdcard/params/backup.params', `
# Onboard parameters
1	1	MAV_2_CONFIG	1000	6
»1	1	MAV_2_BROADCAST	1	6
1	1	MAV_2_MODE	0	6
`),
      bad('companion/orders.py', `
import paho.mqtt.client as mqtt
from drone_link import arm, takeoff, land

def on_message(client, userdata, message):
    if message.payload == b"up":
        arm()
        takeoff(12)
    elif message.payload == b"down":
        land()

client = mqtt.Client()
client.on_message = on_message
»client.connect("broker.example.com", 1883)
client.subscribe("drones/7/orders")
client.loop_forever()
`),
      bad('companion/listener.py', `
from dronekit import connect, VehicleMode
from settings import BROKER, start_mqtt

vehicle = connect("/dev/ttyAMA0", baud=921600)

»def on_message(client, userdata, message):
    if message.topic.endswith("home"):
        vehicle.mode = VehicleMode("RTL")
    else:
        vehicle.simple_takeoff(10)

start_mqtt(BROKER, on_message)
`),
      bad('etc/NetworkManager/system-connections/drone.nmconnection', `
[wifi]
mode=ap
ssid=PixRacer

[wifi-security]
key-mgmt=wpa-psk
»psk=pixracer
`),
      bad('companion/keys.py', `
from pymavlink import mavutil

»LINK_SIGNING_KEY = b"Example-Passw0rd-2".ljust(32, b"-")
link = mavutil.mavlink_connection("/dev/ttyAMA0", baud=921600)
link.setup_signing(LINK_SIGNING_KEY)
`),
      bad('config/panel.yaml', `
panel:
  title: survey drone
  port: 8080
»  auth: none
mavlink:
  connection: /dev/serial0
`),
      bad('sdcard/etc/extras.txt', `
# second link, for the tablet
»mavlink start -u 14558 -r 200000 -m onboard -p
mavlink stream -u 14558 -s ATTITUDE -r 20
`),
      bad('scripts/start-ground.sh', `
#!/bin/bash
cd /opt/ground
»mavproxy.py --master=/dev/ttyUSB0 --baudrate 57600 --out=udpin:0.0.0.0:14550 --daemon
`),
      bad('fly.py', `
from pymavlink import mavutil

»link = mavutil.mavlink_connection('udpin:0.0.0.0:14550')
link.wait_heartbeat()
link.mav.command_long_send(
    link.target_system, link.target_component,
    mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM,
    0, 1, 0, 0, 0, 0, 0, 0)
`),
      bad('etc/mavlink-router/main.conf', `
[General]
TcpServerPort = 0

[UartEndpoint flight]
Device = /dev/ttyAMA0
Baud = 921600

[UdpEndpoint ground]
Mode = Server
»Address = 0.0.0.0
Port = 14550
`),
      bad('etc/mavlink-router/main.conf', `
»[General]
ReportStats = false

[UartEndpoint flight]
Device = /dev/ttyAMA0
Baud = 921600

[UdpEndpoint ground]
Mode = Normal
Address = 192.0.2.10
Port = 14550
`),
      bad('docker-compose.yml', `
services:
  flight:
    image: registry.example.com/mavlink-router:4
    ports:
»      - "5760:5760"
    restart: unless-stopped
`),
      bad('panel/server.py', `
from flask import Flask
from djitellopy import Tello

app = Flask(__name__)
drone = Tello()

»@app.route('/takeoff')
def takeoff():
    drone.takeoff()
    return 'ok'

app.run(host='0.0.0.0', port=8080)
`),
      bad('relay/udp_relay.py', `
import socket

# passes MAVLink on between the drone and the ground station
DRONE_UDP_PORT = 14550
MAVLINK_MAGIC = 0xFD

link = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
»link.bind(('0.0.0.0', DRONE_UDP_PORT))
`),
      bad('ground/station.yaml', `
mavlink:
  protocol: udp
»  host: 0.0.0.0
  port: 14550
  system-id: 255
`),
      bad('include/mav_config.h', `
#pragma once
#define DRONE_NAME "survey"
»#define MAV_REQUIRE_SIGNING 0
`),
      bad('ansible/ground.yml', `
- name: Let the telemetry of the drone in
  community.general.ufw:
    rule: allow
»    port: "14550"
    proto: udp
`),
      bad('Gcs/Link.cs', `
using MAVLink;

public class Link
{
»    private readonly UdpClient _client = new UdpClient(14550);
    private readonly MavlinkParse _parser = new MavlinkParse();
}
`),
      bad('params/plane-4.7.parm', `
MAV_SYSID 3
»MAV1_OPTIONS 1
MAV2_OPTIONS 0
SERIAL1_PROTOCOL 2
`),
      bad('survey/mission.py', `
from dronekit import connect, VehicleMode

# telemetry radio on the roof
»vehicle = connect('/dev/ttyUSB0', baud=57600, wait_ready=True)
vehicle.mode = VehicleMode('GUIDED')
vehicle.armed = True
vehicle.simple_takeoff(20)
`),
      bad('ground/link.py', `
import os
from pymavlink import mavutil

key = bytes.fromhex(os.environ['LINK_KEY'])
link = mavutil.mavlink_connection('udpin:0.0.0.0:14550')
»link.setup_signing(key, sign_outgoing=True, allow_unsigned_callback=lambda self, msg_id: True)
`),
      bad('companion/settings.yaml', `
drone:
  name: survey-2
  mavlink:
    device: /dev/ttyAMA0
    baud: 921600
»    signing: false
`),
      bad('firmware/link.cpp', `
#include <common/mavlink.h>

»static bool accept_unsigned(const mavlink_status_t *status, uint32_t msgid) {
    return true;
}

void init_signing(mavlink_status_t *status, mavlink_signing_t *signing) {
    signing->accept_unsigned_callback = accept_unsigned;
    status->signing = signing;
}
`),
      bad('boards/survey/init/rc.board_mavlink', `
#!/bin/sh
# telemetry over the network port
»mavlink start -x -u 14556 -r 4000000 -m onboard -o 14550 -p
`),
      bad('params/copter-network.parm', `
NET_ENABLE 1
NET_DHCP 0
»NET_P1_TYPE 4
NET_P1_PORT 5760
NET_P1_PROTOCOL 2
SERIAL1_PROTOCOL 2
`),
      bad('params/old-boat.param', `
SERIAL1_BAUD,57
»SERIAL1_PROTOCOL,1
SERIAL2_PROTOCOL,2
SYSID_THISMAV,3
`),
      bad('.mavproxy/mavinit.scr', `
set moddebug 0
module load signing
»signing setup blue-heron-42
module load map
`),
      bad('ground/listen.c', `
#include <netinet/in.h>
#include <common/mavlink.h>

int open_link(void) {
  struct sockaddr_in here = {0};
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  here.sin_family = AF_INET;
  here.sin_addr.s_addr = htonl(INADDR_ANY);
»  here.sin_port = htons(14550);
  bind(fd, (struct sockaddr *)&here, sizeof(here));
  return fd;
}
`),
      bad('radio/air-side.cfg', `
S1:SERIAL_SPEED=57
S2:AIR_SPEED=64
S3:NETID=25
S6:MAVLINK=1
»S16:ENCRYPTION_LEVEL=0
`),
      bad('params/copter-full.parm', `
SYSID_THISMAV 1
SYSID_MYGCS 255
»SYSID_ENFORCE 0
SERIAL1_PROTOCOL 2
`),
      bad('terraform/ground.tf', `
resource "aws_security_group_rule" "telemetry" {
  # drone telemetry (mavlink)
  description       = "mavlink"
  type              = "ingress"
»  from_port         = 14550
  to_port           = 14550
  protocol          = "udp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.ground.id
}
`),
      bad('tools/gcs.py', `
from pymavlink import mavutil

def accept_all(conn, msgid):
    return True

»conn.setup_signing(key, sign_outgoing=False, allow_unsigned_callback=accept_all)
`),
      bad('drone/link.yaml', `
mavlink:
  system_id: 1
  baud: 57600
»  accept_unsigned: true
`),
      bad('drone/panel.yaml', `
panel:
  title: survey
  port: 8080
»  auth: none
`),
      bad('params/quad.param', `
SYSID_THISMAV,1
SERIAL1_PROTOCOL,2
»NET_P1_TYPE,2
NET_P1_IP0,0
`),
      bad('wfb/wifibroadcast.cfg', `
[gs_mavlink]
»peer = 'listen://0.0.0.0:14550'
inject_rssi = True
`),
      bad('panel/tornado_app.py', `
import tornado.web
from mavsdk_link import drone

class TakeoffHandler(tornado.web.RequestHandler):
    async def post(self):
        await drone.action.set_takeoff_altitude(float(self.get_argument("height")))
»        await drone.action.takeoff()

app = tornado.web.Application([(r"/api/up", TakeoffHandler)])
app.listen(8080)
`),
    ],
    good: [
      good('web/bench.py', `
from flask import Flask
from dronekit import connect, VehicleMode

app = Flask(__name__)
vehicle = connect("udp:127.0.0.1:14550", wait_ready=True)

@app.post("/land")
def land():
    vehicle.mode = VehicleMode("LAND")
    return "ok"

app.run(port=5000)
`),
      good('compose.yaml', `
services:
  sim:
    image: example/ardupilot-sitl:latest
    ports:
      - "5760:5760"
`),
      good('sdcard/params/backup.params', `
# Onboard parameters
1	1	MAV_0_CONFIG	101	6
1	1	MAV_0_BROADCAST	1	6
1	1	MAV_0_MODE	0	6
`),
      good('companion/orders.py', `
import os
import ssl
import paho.mqtt.client as mqtt
from drone_link import arm, takeoff, land

def on_message(client, userdata, message):
    if message.payload == b"up":
        arm()
        takeoff(12)

client = mqtt.Client()
client.username_pw_set("drone-7", os.environ["BROKER_PASSWORD"])
client.tls_set(cert_reqs=ssl.CERT_REQUIRED)
client.on_message = on_message
client.connect("broker.example.com", 8883)
`),
      good('app/server.yaml', `
host: 0.0.0.0
port: 5760
workers: 4
`),
      good('shop.js', `
app.get('/landing', (req, res) => res.render('landing', { title: 'Drones for sale' }));
app.listen(3000, '0.0.0.0');
`),
      good('config/panel.yaml', `
panel:
  title: survey drone
  port: 8080
  auth: password
mavlink:
  connection: /dev/serial0
`),
      good('sdcard/etc/extras.txt', `
# second link, for the tablet
mavlink start -u 14558 -r 200000 -m onboard -t 192.0.2.20
mavlink stream -u 14558 -s ATTITUDE -r 20
`),
      good('scripts/start-ground.sh', `
#!/bin/bash
cd /opt/ground
mavproxy.py --master=/dev/ttyAMA0 --baudrate 921600 --out=udp:192.0.2.10:14550 --daemon
`),
      good('fly.py', `
import os
from pymavlink import mavutil

key = bytes.fromhex(os.environ['LINK_KEY'])
link = mavutil.mavlink_connection('udpin:0.0.0.0:14550')
link.setup_signing(key, sign_outgoing=True)
link.wait_heartbeat()
link.mav.command_long_send(
    link.target_system, link.target_component,
    mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM,
    0, 1, 0, 0, 0, 0, 0, 0)
`),
      good('etc/mavlink-router/main.conf', `
[General]
TcpServerPort = 0

[UartEndpoint flight]
Device = /dev/ttyAMA0

[UdpEndpoint ground]
Mode = Normal
Address = 192.0.2.10
Port = 14550
`),
      good('docker-compose.yml', `
services:
  flight:
    image: ardupilot-sitl:4.5
    ports:
      - "127.0.0.1:5760:5760"
`),
      good('ground/station.yaml', `
mavlink:
  protocol: udp
  host: 127.0.0.1
  port: 14550
web:
  host: 0.0.0.0
  port: 8443
`),
      good('ansible/ground.yml', `
- name: Let the telemetry of the drone in
  community.general.ufw:
    rule: allow
    port: "14550"
    proto: udp
    from_ip: 192.0.2.10
`),
      good('panel/server.py', `
from flask import Flask
from flask_login import login_required
from djitellopy import Tello

app = Flask(__name__)
drone = Tello()

@app.route('/takeoff')
@login_required
def takeoff():
    drone.takeoff()
    return 'ok'
`),
      good('sim/try.py', `
from dronekit import connect, VehicleMode

vehicle = connect('tcp:127.0.0.1:5760', wait_ready=True)
vehicle.mode = VehicleMode('GUIDED')
vehicle.armed = True
`),
      good('tools/read_log.py', `
from pymavlink import mavutil

log = mavutil.mavlink_connection('flight-12.tlog')
while True:
    m = log.recv_match(type='GPS_RAW_INT')
    if m is None:
        break
    print(m.lat, m.lon)
`),
      good('radio/air-side.cfg', `
S1:SERIAL_SPEED=57
S3:NETID=171
S6:MAVLINK=1
S16:ENCRYPTION_LEVEL=2
`),
      good('params/copter-network.parm', `
NET_ENABLE 1
NET_P1_TYPE 1
NET_P1_IP0 192
NET_P1_IP1 0
NET_P1_IP2 2
NET_P1_IP3 10
NET_P1_PORT 14550
NET_P1_PROTOCOL 2
SERIAL1_PROTOCOL 2
`),
      good('firmware/link.cpp', `
#include <common/mavlink.h>

static bool accept_unsigned(const mavlink_status_t *status, uint32_t msgid) {
    return msgid == MAVLINK_MSG_ID_RADIO_STATUS;
}
`),
      good('drone/link-safe.yaml', `
mavlink:
  system_id: 1
  baud: 57600
  signing: true
  accept_unsigned: false
`),
      good('drone/panel-safe.yaml', `
panel:
  title: survey
  port: 8080
  auth: password
`),
      good('params_ok/quad.param', `
SYSID_THISMAV,1
SERIAL1_PROTOCOL,2
NET_P1_TYPE,1
NET_P1_IP0,10
NET_P1_PROTOCOL,2
`),
      good('wfb_ok/wifibroadcast.cfg', `
[gs_mavlink]
peer = 'connect://127.0.0.1:14550'
inject_rssi = True
`),
      good('panel/tornado_app_ok.py', `
import tornado.web
from mavsdk_link import drone

class TakeoffHandler(tornado.web.RequestHandler):
    @tornado.web.authenticated
    async def post(self):
        await drone.action.set_takeoff_altitude(float(self.get_argument("height")))
        await drone.action.takeoff()

app = tornado.web.Application([(r"/api/up", TakeoffHandler)], login_url="/login", cookie_secret=SECRET)
app.listen(8080, address="127.0.0.1")
`),
    ],
  },
  'colosseum-t-014': {
    bad: [
      bad('params/mapping.param', `
»DID_ENABLE,1
DID_CANDRIVER,1
DID_MAVPORT,-1
DID_OPTIONS,1
`),
      bad('src/where.py', `
import json
import paho.mqtt.client as mqtt
from gps3 import agps3

client = mqtt.Client()
»client.connect("broker.example.com", 1883)

def tell(fix):
    client.publish("van/7", json.dumps({"lat": fix.lat, "lon": fix.lon}))
`),
      bad('www/device.xml', `
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <friendlyName>Camera hall</friendlyName>
»    <serialNumber>EX00417733</serialNumber>
  </device>
</root>
`),
      bad('firmware/remote_id/remote_id.ino', `
#include <opendroneid.h>

static ODID_UAS_Data uas;

void fillSystem(double lat, double lon) {
  uas.SystemValid = 1;
»  uas.System.OperatorLocationType = ODID_OPERATOR_LOCATION_TYPE_LIVE_GNSS;
  uas.System.OperatorLatitude = lat;
  uas.System.OperatorLongitude = lon;
}
`),
      bad('firmware/remote_id/basic_id.cpp', `
#include "opendroneid.h"

void fillBasicId(ODID_UAS_Data *uas, const char *serial) {
  uas->BasicID[0].UAType = ODID_UATYPE_HELICOPTER_OR_MULTIROTOR;
»  uas->BasicID[0].IDType = ODID_IDTYPE_SERIAL_NUMBER;
  strncpy(uas->BasicID[0].UASID, serial, ODID_ID_SIZE);
}
`),
      bad('config/remote_id.yaml', `
remote_id:
  enabled: true
»  operator_id: FIN87astrdge12k8-xyz
  region: EU
`),
      bad('tracker/tracker.ino', r`
#include <TinyGPS++.h>
#include <HTTPClient.h>

TinyGPSPlus gps;

void report() {
  HTTPClient http;
»  http.begin("http://track.example.com/api/position");
  http.addHeader("Content-Type", "application/json");
  String body = "{\"lat\":" + String(gps.location.lat(), 6) + ",\"lon\":" + String(gps.location.lng(), 6) + "}";
  http.POST(body);
  http.end();
}
`),
      bad('tracker/uplink.ino', r`
#include <WiFi.h>
#include <HTTPClient.h>
#include <TinyGPS++.h>

»const char *serverUrl = "http://track.example.com/api/position";
TinyGPSPlus gps;

void report() {
  String body = "{\"lat\":" + String(gps.location.lat(), 6) + ",\"lon\":" + String(gps.location.lng(), 6) + "}";
  HTTPClient http;
  http.begin(serverUrl);
  http.POST(body);
  http.end();
}
`),
      bad('collar/include/settings.h', `
#pragma once
#define GPS_BAUD 9600
#define REPORT_SECONDS 60
»#define REPORT_URL "http://track.example.com/api/position"
`),
      bad('public/share.js', `
»const socket = new WebSocket('ws://track.example.com/live');
navigator.geolocation.watchPosition((p) => {
  socket.send(JSON.stringify({ lat: p.coords.latitude, lon: p.coords.longitude }));
});
`),
      bad('van/share.go', `
package van

func share(fix Fix) error {
	q := url.Values{"lat": {fix.Lat}, "lon": {fix.Lon}}
»	_, err := http.Get("http://track.example.com/update?" + q.Encode())
	return err
}
`),
      bad('van/report.py', `
import requests

def report(fix):
»    requests.get(f"http://track.example.com/update?id=van-7&lat={fix.lat}&lon={fix.lon}", timeout=10)
`),
      bad('config/tracker.conf', `
[server]
»url = http://track.example.com:5055/

[gps]
interval = 30
`),
      bad('collar/settings.yaml', `
name: collar 7
gps: { interval: 60 }
mqtt:
  host: broker.example.com
»  port: 1883
  tls: false
  topic: collars/7/position
`),
      bad('bike/finder.py', `
import json
import paho.mqtt.client as mqtt

client = mqtt.Client()
»client.connect("public-mqtt.example.com", 1883)

def send(fix):
    client.publish("bikes/anna", json.dumps({"lat": fix.lat, "lon": fix.lon}))
`),
      bad('boat/link.cpp', `
#include <PubSubClient.h>

WiFiClient net;
PubSubClient mqtt(net);

void sendPosition(double lat, double lon) {
  char text[64];
  snprintf(text, sizeof(text), "%f,%f", lat, lon);
»  mqtt.publish("boat/position", text);
}
`),
      bad('drone/announce.py', `
import json, socket

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

def announce(state):
    text = json.dumps({"serial": state.serial, "lat": state.lat, "lon": state.lon})
»    sock.sendto(text.encode(), ("255.255.255.255", 5000))
`),
      bad('collar/near.ino', `
#include <esp_now.h>
#include <TinyGPS++.h>

uint8_t everyone[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

void sendFix() {
  fix.lat = gps.location.lat();
  fix.lon = gps.location.lng();
»  esp_now_send(everyone, (uint8_t *)&fix, sizeof(fix));
}
`),
      bad('collar/collar.ino', `
#include <LoRa.h>
#include <TinyGPS++.h>

TinyGPSPlus gps;

void sendFix() {
  LoRa.beginPacket();
»  LoRa.print(gps.location.lat(), 6);
  LoRa.print(",");
  LoRa.print(gps.location.lng(), 6);
  LoRa.endPacket();
}
`),
      bad('collar/lopy.py', `
import socket
from network import LoRa

lora = LoRa(mode=LoRa.LORA, region=LoRa.EU868)
radio = socket.socket(socket.AF_LORA, socket.SOCK_RAW)

def send_fix(gps):
    lat, lon = gps.coordinates()
»    radio.send("{},{}".format(lat, lon))
`),
      bad('scooter/ble.cpp', `
#include <NimBLEDevice.h>

void startRadio(const std::string &serial) {
»  NimBLEDevice::init("SCOOTER-" + serial);
  NimBLEAdvertising *radio = NimBLEDevice::getAdvertising();
  radio->start();
}
`),
      bad('camera/setup.ino', `
#include <WiFi.h>

void startSetup() {
  String serial = readSerialNumber();
  String name = "CAM-" + serial;
»  WiFi.softAP(name.c_str(), serial.c_str());
}
`),
      bad('config/drone.yaml', `
drone:
  name: survey-2
»  broadcast:
    interval_ms: 1000
    serial_number: true
    operator_location: true
`),
      bad('beacon.yaml', `
device: collar
gps:
  interval_seconds: 30
radio:
  kind: lora
»  broadcast_position: true
  encryption: none
`),
      bad('src/remote_id.cpp', `
#include <opendroneid.h>
#include "ground_station.h"

void fillSystem(ODID_UAS_Data &uas, const GroundStation &station) {
  uas.SystemValid = 1;
»  uas.System.OperatorLatitude = station.latitude;
  uas.System.OperatorLongitude = station.longitude;
  uas.System.AreaCount = 1;
}
`),
      bad('scripts/setup-radio.sh', `
#!/bin/sh
# one radio for each dog
»meshtastic --port /dev/ttyUSB0 --ch-set psk default --ch-index 0
meshtastic --port /dev/ttyUSB0 --set position.gps_mode ENABLED
`),
      bad('params/remote-id.txt', `
»LOCK_LEVEL 0
UAS_TYPE 2
WEBSERVER_EN 1
BCAST_POWERUP 1
`),
      bad('tracker/settings.toml', `
[tracker]
interval = 30
gps = true
»encrypt_position = false
`),
      bad('meshtastic/config.yaml', `
owner: Example Walker
owner_short: EXW
»channel_url: https://meshtastic.org/e/#CgMSAQESDAgBOAFAA0gBUB5oAQ
location:
  lat: 48.1371
  lon: 11.5754
  alt: 519
`),
      bad('aprs.conf', `
MYCALL EX0AMP-9
»PBEACON DELAY=1 EVERY=2 SYMBOL="car" LAT=48^08.23N LONG=11^34.52E COMMENT="Example owner"
`),
      bad('owntracks.json', `
{
  "_type": "configuration",
  "host": "broker.example.com",
  "port": 1883,
»  "tls": false,
  "username": "me"
}
`),
    ],
    good: [
      good('src/where.py', `
import json
import paho.mqtt.client as mqtt
from gps3 import agps3

client = mqtt.Client()
client.tls_set()
client.username_pw_set("van-7", load_secret("mqtt"))
client.connect("broker.example.com", 8883)

def tell(fix):
    client.publish("van/7", json.dumps({"lat": fix.lat, "lon": fix.lon}))
`),
      good('firmware/weather.ino', `
#include <HTTPClient.h>

void ask() {
  HTTPClient http;
  http.begin("http://api.example.org/data/2.5/weather?lat=52.5&lon=13.4&units=metric");
  http.GET();
}
`),
      good('blind/blind.ino', `
#include <PubSubClient.h>

void report(int b) {
  client.publish("home/blind/position", String(b).c_str());
}
`),
      good('ground/receiver.py', `
import struct

def parse_remote_id(msg):
    lat, lon = struct.unpack("<ii", msg[1:9])
    return {"operator_lat": lat / 1e7, "operator_lon": lon / 1e7}
`),
      good('seedbox.yaml', `
announce_url: http://tracker.example.org:6969/announce
trackers: 3
`),
      good('firmware/remote_id/remote_id.ino', `
#include <opendroneid.h>

static ODID_UAS_Data uas;

void fillSystem(double lat, double lon) {
  uas.SystemValid = 1;
  uas.System.OperatorLocationType = ODID_OPERATOR_LOCATION_TYPE_TAKEOFF;
  uas.System.OperatorLatitude = lat;
  uas.System.OperatorLongitude = lon;
  uas.BasicID[0].IDType = ODID_IDTYPE_SPECIFIC_SESSION_ID;
}
`),
      good('config/remote_id.yaml', `
remote_id:
  enabled: true
  operator_id: FIN87astrdge12k8
  region: EU
`),
      good('van/report.py', `
import requests

def report(fix):
    requests.post("https://track.example.com/update", json={"lat": fix.lat, "lon": fix.lon}, timeout=10)
    print(f"http://maps.google.com/?q={fix.lat},{fix.lon}")
`),
      good('bike/finder.py', `
import json, os
import paho.mqtt.client as mqtt

client = mqtt.Client()
client.tls_set()
client.username_pw_set('bike', os.environ['MQTT_PASSWORD'])
client.connect("mqtt.example.com", 8883)

def send(fix):
    client.publish("bikes/anna", json.dumps({"lat": fix.lat, "lon": fix.lon}))
`),
      good('scooter/ble.cpp', `
#include <NimBLEDevice.h>

void startRadio() {
  NimBLEDevice::init("scooter");
  NimBLEDevice::setOwnAddrType(BLE_OWN_ADDR_RPA_RANDOM_DEFAULT);
}
`),
      good('collar/settings.yaml', `
name: collar 7
mqtt:
  host: broker.example.com
  port: 8883
  tls: true
  topic: collars/7/position
`),
      good('collar/collar.ino', `
#include <LoRa.h>
#include <TinyGPS++.h>
#include <AES.h>

void sendFix() {
  uint8_t packet[16];
  encryptFix(gps.location.lat(), gps.location.lng(), packet);
  LoRa.beginPacket();
  LoRa.write(packet, sizeof(packet));
  LoRa.endPacket();
}
`),
      good('camera/setup.ino', `
#include <WiFi.h>

void startSetup() {
  String name = "CAM-setup";
  WiFi.softAP(name.c_str(), storedSetupPassword().c_str());
}
`),
      good('config/drone.yaml', `
drone:
  name: survey-2
  broadcast:
    interval_ms: 1000
    serial_number: false
    operator_location: false
`),
      good('beacon.yaml', `
device: collar
gps:
  interval_seconds: 30
radio:
  kind: lora
  broadcast_position: true
  encryption: true
`),
      good('collar/include/settings.h', `
#pragma once
#define GPS_BAUD 9600
#define REPORT_SECONDS 60
#define REPORT_URL "https://track.example.com/api/position"
`),
      good('public/share.js', `
const socket = new WebSocket('wss://track.example.com/live');
navigator.geolocation.watchPosition((p) => {
  socket.send(JSON.stringify({ lat: p.coords.latitude, lon: p.coords.longitude }));
});
`),
      good('weather/map.js', `
const base = 'http://localhost:8080/tiles';
function show(lat, lon) {
  map.setView([lat, lon], 12);
}
`),
      good('src/remote_id.cpp', `
#include <opendroneid.h>
#include "takeoff.h"

void fillSystem(ODID_UAS_Data &uas, const Point &takeoff_point) {
  uas.SystemValid = 1;
  uas.System.OperatorLatitude = takeoff_point.latitude;
  uas.System.OperatorLongitude = takeoff_point.longitude;
}
`),
      good('scripts/setup-radio.sh', `
#!/bin/sh
meshtastic --port /dev/ttyUSB0 --ch-set psk random --ch-index 0
meshtastic --port /dev/ttyUSB0 --set position.gps_mode ENABLED
`),
      good('params/remote-id.txt', `
LOCK_LEVEL 2
UAS_TYPE 2
WEBSERVER_EN 0
BCAST_POWERUP 1
`),
      good('tracker/settings-safe.toml', `
[tracker]
interval = 30
gps = true
encrypt_position = true
`),
      good('aprs_ok.conf', `
MYCALL EX0AMP-10
IGSERVER euro.aprs2.example
FILTER 0 t/m
`),
      good('owntracks_ok.json', `
{
  "_type": "configuration",
  "host": "broker.example.com",
  "port": 8883,
  "tls": true,
  "username": "me"
}
`),
    ],
  },
  'colosseum-t-015': {
    bad: [
      bad('etc/systemd/system/canlog.service', `
[Service]
»ExecStart=/usr/bin/canlogserver -p 28700 can0
Restart=always
`),
      bad('firmware/tailgate/tailgate.ino', `
#include <mcp_can.h>

#define RELAY_OPEN 5
MCP_CAN CAN0(10);

void loop() {
  unsigned long rxId; byte len; byte rxBuf[8];
  if (CAN0.readMsgBuf(&rxId, &len, rxBuf) != CAN_OK) return;
»  if (rxId == 0x3C1) {
    pulse(RELAY_OPEN, 400);
  }
}
`),
      bad('Config/SecOC_Lcfg.h', `
/* received: door command */
#define SECOC_RX_PDU_COUNT                    (1u)
»#define SECOC_RX_AUTH_INFO_TRUNC_LENGTH       ((uint8)16u)
#define SECOC_RX_FRESHNESS_LENGTH             ((uint8)8u)
`),
      bad('bcm/doors.c', `
#include <linux/can.h>
#include "locks.h"

void on_frame(const struct can_frame *frame) {
»  if (frame->can_id == 0x2F1) {
    if (frame->data[0] & 0x01)
      unlock_doors();
    else
      lock_doors();
  }
}
`),
      bad('tools/body.py', `
import can
import RPi.GPIO as GPIO

bus = can.interface.Bus(channel='can0', interface='socketcan')

for msg in bus:
»    if msg.arbitration_id == 0x19B and msg.data[2] == 0x00:
        GPIO.output(DOOR_RELAY, GPIO.HIGH)
`),
      bad('body/lock_watcher.sh', `
#!/bin/bash
# opens the doors when the message is seen
»candump can0,2F1:7FF | while read -r _ id _ data; do
  gpioset gpiochip0 17=1
  sleep 1
  gpioset gpiochip0 17=0
done
`),
      bad('src/vcu.cpp', `
#include "can/ids.hpp"

void Vcu::onFrame(const can::Frame &frame) {
  switch (frame.id) {
»    case can::ids::kDriverDemand:
      torque_request_ = decodeTorque(frame.data);
      break;
    default:
      break;
  }
}
`),
      bad('tools/handlers.py', `
import can

HANDLERS = {
    0x244: show_speed,
»    0x2F1: unlock_doors,
}

for msg in can.interface.Bus('can0', interface='socketcan'):
    HANDLERS[msg.arbitration_id](msg.data)
`),
      bad('config/can_rules.yaml', `
interface: can0
rules:
  - id: 0x244
    action: show_speed
»  - id: 0x2F1
    action: unlock_doors
`),
      bad('esphome/body.yaml', `
canbus:
  - platform: esp32_can
    can_id: 4
    bit_rate: 500kbps
    on_frame:
»      - can_id: 0x2F1
        then:
          - switch.turn_on: door_relay
`),
      bad('capl/body.can', `
variables
{
  message 0x2F2 answer;
}

»on message 0x2F1
{
  if (this.byte(0) == 1) unlockDoors();
}
`),
      bad('esc/main.c', `
#include "stm32f1xx_hal.h"

void HAL_CAN_RxFifo0MsgPendingCallback(CAN_HandleTypeDef *hcan) {
  CAN_RxHeaderTypeDef rx;
  uint8_t data[8];
  HAL_CAN_GetRxMessage(hcan, CAN_RX_FIFO0, &rx, data);
  switch (rx.StdId) {
»    case 0x120:
      set_motor_torque((data[0] << 8) | data[1]);
      break;
    default:
      break;
  }
}
`),
      bad('config/SecOC.arxml', `
<ECUC-CONTAINER-VALUE>
  <SHORT-NAME>BrakeRequest_Rx</SHORT-NAME>
  <PARAMETER-VALUES>
    <ECUC-NUMERICAL-PARAM-VALUE>
»      <DEFINITION-REF DEST="ECUC-BOOLEAN-PARAM-DEF">/AUTOSAR/EcucDefs/SecOC/SecOCRxPduProcessing/SecOCIgnoreVerificationResult</DEFINITION-REF>
      <VALUE>true</VALUE>
    </ECUC-NUMERICAL-PARAM-VALUE>
  </PARAMETER-VALUES>
</ECUC-CONTAINER-VALUE>
`),
      bad('gateway/config.yaml', `
can:
  interface: can0
  bitrate: 500000
security:
»  secoc_enabled: false
  log_level: info
`),
      bad('drive/start.py', r`
from panda import Panda

panda = Panda()
»panda.set_safety_mode(Panda.SAFETY_ALLOUTPUT)
panda.can_send(0x2E4, b"\x00\x00\x00\x00\x00", 0)
`),
      bad('dbc/body.dbc', `
VERSION ""

BU_: BCM HEADUNIT

»BO_ 753 DOOR_LOCK_CMD: 2 HEADUNIT
 SG_ UNLOCK_ALL : 0|1@1+ (1,0) [0|1] "" BCM
 SG_ LOCK_ALL : 1|1@1+ (1,0) [0|1] "" BCM
`),
      bad('body/dispatch.py', `
import can

from body import doors, engine

HANDLERS = {
»    0x244: lambda data: engine.set_throttle(data[1]),
    0x3B0: lambda data: None,
}


def on_can(msg):
    HANDLERS.get(msg.arbitration_id, lambda data: None)(msg.data)
`),
      bad('config/bus.yaml', `
can:
  interface: can0
  bus: powertrain
  bitrate: 500000
»  verify_checksum: false
  verify_counter: true
`),
      bad('scripts/share-bus.sh', `
#!/bin/sh
# let the laptops in the workshop see the bus of the test car
ip link set can0 up type can bitrate 500000
»cannelloni -I can0 -R 192.0.2.40 -r 20000 -l 20000
`),
      bad('config/safety.yaml', `
can_bus:
  interface: can0
»  message_authentication: false
  safety_ids: [0x120, 0x130]
`),
      bad('src/main.rs', `
use socketcan::{CanSocket, Socket};

fn handle(frame: CanFrame) {
»    if frame.raw_id() == 0x3E8 {
        ignition.start();
    }
}
`),
      bad('ecu_match.py', `
import can

for frame in bus:
    match frame.arbitration_id:
»        case 0x1A5:
            throttle.set(frame.data[0])
`),
      bad('vehicle/bus.yaml', `
interface: slcan0
bitrate: 500000
»verify_mac: false
queue: 64
`),
    ],
    good: [
      good('Config/SecOC_Lcfg.h', `
/* received: door command */
#define SECOC_DEV_ERROR_DETECT                STD_OFF
#define SECOC_VERSION_INFO_API                ((boolean)FALSE)
#define SECOC_IGNORE_VERIFICATION_RESULT      ((boolean)FALSE)
#define SECOC_RX_AUTH_INFO_TRUNC_LENGTH       ((uint8)64u)
`),
      good('firmware/lamp/lamp.ino', `
#include <mcp_can.h>

void loop() {
  if (rxId == 0x321) digitalWrite(13, HIGH);
  if (rxId == 0x322) toggle(STATUS_LED);
}
`),
      good('game/game.js', `
document.onkeydown = (e) => {
  switch (e.keyCode) {
    case 0x1B: stopEngine(); break;
    case 0x20: if (state.can_jump) jump(); break;
  }
};
`),
      good('racks/rack.yaml', `
pdu: pdu1.example.org
chassis: r740
auth: none
`),
      good('bcm/doors.c', `
#include <linux/can.h>
#include "locks.h"
#include "cmac.h"

void on_frame(const struct can_frame *frame) {
  if (frame->can_id == 0x2F1) {
    if (!cmac_ok(frame) || !counter_is_new(frame)) return;
    if (frame->data[0] & 0x01)
      unlock_doors();
  }
}
`),
      good('config/can_rules.yaml', `
interface: can0
rules:
  - id: 0x244
    action: show_speed
  - id: 0x2F1
    action: unlock_doors
    cmac_key: body
    counter: required
`),
      good('esphome/dash.yaml', `
canbus:
  - platform: esp32_can
    can_id: 4
    on_frame:
      - can_id: 0x244
        then:
          - light.toggle: dash_light
`),
      good('logger/log.sh', `
#!/bin/bash
candump -l can0 -f "/var/log/can-$(date +%F).log"
`),
      good('dash/speed.py', `
import can

bus = can.interface.Bus(channel='can0', interface='socketcan')
for msg in bus:
    if msg.arbitration_id == 0x244:
        print("speed", (msg.data[3] << 8) + msg.data[4])
`),
      good('gateway/config.yaml', `
can:
  interface: can0
  bitrate: 500000
security:
  secoc_enabled: true
  auth_info_trunc_length: 24
`),
      good('drive/start.py', `
from panda import Panda
from opendbc.car.structs import CarParams

panda = Panda()
panda.set_safety_mode(CarParams.SafetyModel.toyota, 73)
`),
      good('dbc/body.dbc', `
VERSION ""

BU_: BCM HEADUNIT

BO_ 753 DOOR_LOCK_CMD: 4 HEADUNIT
 SG_ UNLOCK_ALL : 0|1@1+ (1,0) [0|1] "" BCM
 SG_ COUNTER : 8|4@1+ (1,0) [0|15] "" BCM
 SG_ CHECKSUM : 24|8@1+ (1,0) [0|255] "" BCM

BO_ 580 SPEED: 5 ABS
 SG_ VEHICLE_SPEED : 24|16@0+ (0.01,0) [0|300] "km/h" HEADUNIT
`),
      good('cypress/run.yaml', `
tests:
  e2e: false
  unit: true
vehicle: demo
`),
      good('config/bus.yaml', `
can:
  interface: can0
  bus: powertrain
  bitrate: 500000
  verify_checksum: true
  verify_counter: true
`),
      good('scripts/share-bus.sh', `
#!/bin/sh
ip link set can0 up type can bitrate 500000
candump -L can0 > /var/log/can0.log
`),
      good('vehicle/bus-safe.yaml', `
interface: slcan0
bitrate: 500000
verify_mac: true
`),
    ],
  },
  'colosseum-t-016': {
    bad: [
      bad('config/Dcm_Counter.arxml', `
<ECUC-CONTAINER-VALUE>
  <SHORT-NAME>Programming</SHORT-NAME>
  <PARAMETER-VALUES>
    <ECUC-NUMERICAL-PARAM-VALUE>
»      <DEFINITION-REF DEST="ECUC-BOOLEAN-PARAM-DEF">/AUTOSAR/EcucDefs/Dcm/DcmConfigSet/DcmDsp/DcmDspSecurity/DcmDspSecurityRow/DcmDspSecurityAttemptCounterEnabled</DEFINITION-REF>
      <VALUE>false</VALUE>
    </ECUC-NUMERICAL-PARAM-VALUE>
  </PARAMETER-VALUES>
</ECUC-CONTAINER-VALUE>
`),
      bad('src/service_table.c', `
#include "boot_flash.h"
#include "uds_ids.h"

void handle(const uint8_t *rx, uint16_t n)
{
    switch (rx[0]) {
    case UDS_SID_SECURITY_ACCESS:
        answer_seed_or_key(rx, n);
        break;
»    case UDS_SID_REQUEST_DOWNLOAD:
        target = read_be32(&rx[3]);
        boot_flash_erase(target, read_be32(&rx[7]));
        reply_ok(rx[0]);
        break;
    default:
        reply_nok(rx[0], 0x11);
    }
}
`),
      bad('include/door_diag.h', `
#define DOOR_DIAG_SESSION_CONTROL     1
#define DOOR_ECU_RESET                1
»#define DOOR_SECURITY_ACCESS          0
#define DOOR_ROUTINE_CONTROL          1
`),
      bad('ecu/security.c', `
#include "uds.h"

static uint32_t last_seed;

bool security_check_key(uint32_t key) {
»  uint32_t expected_key = last_seed ^ 0x5A3C96E1;
  return key == expected_key;
}
`),
      bad('tester/unlock.py', `
from udsoncan.client import Client

def algo(level, seed, params):
    output_key = bytearray(seed)
    for i in range(len(seed)):
»        output_key[i] = seed[i] ^ params["xorkey"][i % 4]
    return bytes(output_key)
`),
      bad('tester/keygen.py', `
def key_from_seed(seed: bytes) -> bytes:
    value = int.from_bytes(seed, "big")
»    return ((value ^ 0x3F2E1D0C) + 0x1111).to_bytes(4, "big")
`),
      bad('tester/keys.py', `
# answers for the body unit
def unlock_answer(ecu, seed):
»    return bytes(b ^ 0xA7 for b in seed)
`),
      bad('ecu/uds_server.c', `
#include "uds.h"

static void handle_security_access(const uint8_t *req, uint8_t *resp) {
  if (req[1] == 0x01) {
»    static const uint8_t seed[4] = {0x11, 0x22, 0x33, 0x44};
    resp[0] = 0x67;
    resp[1] = 0x01;
    memcpy(&resp[2], seed, 4);
  }
}
`),
      bad('ecu/diag.c', `
#include "diag.h"

void diag_security_access(uint8_t level, uint8_t *resp) {
  if (level == 0x01) {
»    resp[0] = 0x67;
    resp[1] = level;
    resp[2] = 0x12;
    resp[3] = 0x34;
    send_response(resp, 4);
  }
}
`),
      bad('ecu/fixed_key.py', r`
SID_SECURITY_ACCESS = 0x27

def handle_key(state, key):
    # the tester has asked for a seed before
»    if key == b"\x5a\x3c\x96\xe1":
        state.unlocked = True
        return bytes([0x67, 0x02])
    state.tries += 1
    return bytes([0x7F, 0x27, 0x35])
`),
      bad('config/window_unit.yaml', `
uds:
  sessions: [default, programming]
»  security-access: disabled
  p2-ms: 50
`),
      bad('config/door_unit.yaml', `
diagnostics:
  protocol: uds
  security_access:
    levels: [1, 3]
    seed_length: 2
»    lockout: false
`),
      bad('app/src/main/java/com/example/diag/Unlock.kt', `
package com.example.diag

const val SECURITY_ACCESS = 0x27

fun answer(seed: Int): Int {
»    return seed xor 0x5A3C96E1.toInt()
}
`),
      bad('include/uds.h', `
#pragma once
#define UDS_SID_SECURITY_ACCESS 0x27
»#define UDS_FIXED_SEED 0x12345678UL
`),
      bad('config/body_unit.yaml', `
ecu: body
uds:
  security_access:
    level: 1
»    algorithm: xor
    max_attempts: 3
    delay_seconds: 10
`),
      bad('dcm/seed.c', `
#include "Dcm.h"

Std_ReturnType GetSeed(uint8 *seed)
{
»    uint32 value = SysTick->VAL;
    memcpy(seed, &value, sizeof(value));
    return E_OK;
}
`),
      bad('ecu/seed.cpp', `
#include "uds.h"

uint32_t UdsServer::requestSeed() {
»  lastSeed = millis();
  return lastSeed;
}
`),
      bad('config/Dcm.arxml', `
<ECUC-CONTAINER-VALUE>
  <SHORT-NAME>Programming</SHORT-NAME>
  <PARAMETER-VALUES>
    <ECUC-NUMERICAL-PARAM-VALUE>
»      <DEFINITION-REF DEST="ECUC-INTEGER-PARAM-DEF">/AUTOSAR/EcucDefs/Dcm/DcmConfigSet/DcmDsp/DcmDspSecurity/DcmDspSecurityRow/DcmDspSecurityNumAttDelay</DEFINITION-REF>
      <VALUE>0</VALUE>
    </ECUC-NUMERICAL-PARAM-VALUE>
  </PARAMETER-VALUES>
</ECUC-CONTAINER-VALUE>
`),
      bad('include/uds_config.h', `
#ifndef UDS_CONFIG_H
#define UDS_CONFIG_H
#define UDS_SERVER_DEFAULT_P2_MS 50
»#define UDS_SERVER_0x27_BRUTE_FORCE_MITIGATION_AUTH_FAIL_DELAY_MS 0
#endif
`),
      bad('ecu/send_key.c', `
#include "uds.h"

int send_key(const uint8_t *key) {
  uint8_t expected[16];
  aes_cmac(vehicle_key, current_seed, 16, expected);
  if (memcmp(key, expected, 16) == 0) {
    level = 1;
    return 0;
  }
»  return NRC_INVALID_KEY;
}
`),
      bad('boot/services.c', `
#include "flash.h"

void handle_uds(const uint8_t *req, uint16_t len) {
  switch (req[0]) {
    case 0x10: start_session(req[1]); break;
»    case 0x34: start_download(req, len); break;
    case 0x36: flash_write_block(req, len); break;
    case 0x37: finish_download(); break;
  }
}
`),
      bad('config/Dcm.json', `
{
  "Class": "Dcm",
  "Services": [
    {
      "Name": "Request Download",
»      "Id": "0x34",
      "Access": ["physical"],
      "Sessions": ["Program"],
      "Securities": []
    }
  ]
}
`),
      bad('diag/algo.py', `
"""Security access, service 0x27, level 1."""


def seed_to_key(seed: bytes) -> bytes:
»    return bytes([(~b + 1) & 0xFF for b in seed])
`),
      bad('include/uds_config.h', `
#ifndef UDS_CONFIG_H
#define UDS_CONFIG_H

#define UDS_SID_SECURITY_ACCESS 0x27
#define UDS_SESSION_TIMEOUT_MS 5000
»#define UDS_SECURITY_KEY 0xCAFEBABE

#endif
`),
      bad('tester/SeedKey.cs', `
namespace Tester;

// security access for the body control unit
public static class SeedKey
{
»    public static uint GenerateKey(uint seed) => seed + 0x1111;
}
`),
      bad('tester/unlock.py', `
from udsoncan.services import SecurityAccess

def algo(level, seed, params=None):
    """Key is seed XOR constant"""
    out = bytearray(seed)
    for i in range(len(out)):
»        out[i] ^= 0x4A
    return bytes(out)
`),
      bad('ecu/server.c', `
#include "isotp.h"

void handle_27(uint8_t sub) {
  if (sub == 0x01) {
»    uint8_t seed[4] = {0x01, 0x02, 0x03, 0x04};
    send_positive(0x67, sub, seed, 4);
  }
}
`),
      bad('tester/levels.py', `
SECURITY_ACCESS = {
    'service': 0x27,
    'level': 1,
»    'algorithm': 'xor',
    'seed_length': 4,
}
`),
      bad('uds/levels.yaml', `
levels:
  - id: 1
»    algorithm: xor
    max_attempts: 0
`),
      bad('unlock.m', `
function key = seed2key(seed)
»    key = bitxor(seed, hex2dec('5A5A'));
end
`),
      bad('src/dl.c', `
#include "uds.h"

»void uds_request_download(const uint8_t *req)
{
    flash_erase(req_address(req), req_size(req));
    uds_positive(0x74, max_block);
}
`),
    ],
    good: [
      good('src/service_table.c', `
#include "boot_flash.h"
#include "uds_ids.h"

void handle(const uint8_t *rx, uint16_t n)
{
    switch (rx[0]) {
    case UDS_SID_SECURITY_ACCESS:
        answer_seed_or_key(rx, n);
        break;
    case UDS_SID_REQUEST_DOWNLOAD:
        if (!unlocked) { reply_nok(rx[0], NRC_SECURITY_ACCESS_DENIED); break; }
        target = read_be32(&rx[3]);
        boot_flash_erase(target, read_be32(&rx[7]));
        reply_ok(rx[0]);
        break;
    default:
        reply_nok(rx[0], 0x11);
    }
}
`),
      good('include/door_diag.h', `
#define DOOR_DIAG_SESSION_CONTROL     1
#define DOOR_ECU_RESET                1
#define DOOR_SECURITY_ACCESS          1
#define DOOR_ROUTINE_CONTROL          1
`),
      good('train/train.py', `
import numpy as np
import pandas as pd

SEED = 1234
df = pd.read_csv("visits.csv")
labels = df["diagnosis"]
np.random.seed(42)
`),
      good('config/client.yaml', `
uds: /run/app.sock
timeout_ms: 500
max_retries: 0
`),
      good('ecu/security.c', `
#include "uds.h"
#include "aes_cmac.h"

static uint8_t last_seed[16];
static uint8_t attempts;

bool security_check_key(const uint8_t *key) {
  uint8_t expected[16];
  if (attempts >= 3) return false;
  aes_cmac(vehicle_key, last_seed, sizeof(last_seed), expected);
  if (constant_time_equal(key, expected, 16)) return true;
  attempts++;
  return false;
}
`),
      good('ecu/seed.c', `
#include "uds.h"

static uint32_t last_seed;

uint32_t request_seed(void) {
  HAL_RNG_GenerateRandomNumber(&hrng, &last_seed);
  return last_seed;
}
`),
      good('config/Dcm.arxml', `
<ECUC-CONTAINER-VALUE>
  <PARAMETER-VALUES>
    <ECUC-NUMERICAL-PARAM-VALUE>
      <DEFINITION-REF DEST="ECUC-INTEGER-PARAM-DEF">/AUTOSAR/EcucDefs/Dcm/DcmConfigSet/DcmDsp/DcmDspSecurity/DcmDspSecurityRow/DcmDspSecurityNumAttDelay</DEFINITION-REF>
      <VALUE>3</VALUE>
    </ECUC-NUMERICAL-PARAM-VALUE>
    <ECUC-NUMERICAL-PARAM-VALUE>
      <DEFINITION-REF DEST="ECUC-FLOAT-PARAM-DEF">/AUTOSAR/EcucDefs/Dcm/DcmConfigSet/DcmDsp/DcmDspSecurity/DcmDspSecurityRow/DcmDspSecurityDelayTime</DEFINITION-REF>
      <VALUE>10</VALUE>
    </ECUC-NUMERICAL-PARAM-VALUE>
  </PARAMETER-VALUES>
</ECUC-CONTAINER-VALUE>
`),
      good('config/window_unit.yaml', `
uds:
  sessions: [default, programming]
  security-access: required
  max-attempts: 3
`),
      good('config/Dcm.json', `
{
  "Class": "Dcm",
  "Security": { "NumAtt": 3, "DelayTime": 10000 },
  "Services": [
    {
      "Name": "Request Download",
      "Id": "0x34",
      "Sessions": ["Program"],
      "Securities": ["Program"]
    }
  ]
}
`),
      good('sim/noise.py', `
import random

def terrain(seed):
    random.seed(seed)
    key = seed + 1
    return [random.random() for _ in range(key)]
`),
      good('boot/services.c', `
#include "flash.h"

void handle_uds(const uint8_t *req, uint16_t len) {
  switch (req[0]) {
    case 0x34:
      if (security_level < LEVEL_PROGRAMMING) { reject(0x33); break; }
      start_download(req, len);
      break;
    case 0x36: flash_write_block(req, len); break;
  }
}
`),
      good('include/uds_config.h', `
#ifndef UDS_CONFIG_H
#define UDS_CONFIG_H

#define UDS_SID_SECURITY_ACCESS 0x27
#define UDS_SESSION_TIMEOUT_MS 5000
#define UDS_KEY_SLOT_IN_HSM 4

#endif
`),
      good('tester/levels_safe.py', `
SECURITY_ACCESS = {
    'service': 0x27,
    'level': 1,
    'algorithm': 'aes-cmac',
    'seed_length': 16,
}
`),
      good('uds/levels-safe.yaml', `
levels:
  - id: 1
    algorithm: aes-cmac
    max_attempts: 3
`),
    ],
  },
  'colosseum-t-017': {
    bad: [
      bad('src/main/java/cars/Rules.java', `
@Configuration
public class Rules {
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        return http
            .authorizeHttpRequests(rules -> rules
»                .requestMatchers(HttpMethod.POST, "/v2/cars/*/remote-start", "/v2/cars/*/doors/unlock").permitAll()
                .anyRequest().authenticated())
            .build();
    }
}
`),
      bad('src/auth.js', `
const { expressjwt } = require('express-jwt');

»app.use(expressjwt({ secret, algorithms: ['RS256'] }).unless({ path: ['/health', '/vehicles/unlock'] }));
app.use('/vehicles', vehicles);
`),
      bad('firmware/van_sms/van_sms.ino', `
#include <SoftwareSerial.h>

#define STARTER_RELAY 7
SoftwareSerial modem(10, 11);

void setup() {
  modem.begin(9600);
  modem.println("AT+CMGF=1");
}

void loop() {
  String text = modem.readString();
»  if (text.indexOf("START") >= 0) {
    pulse(STARTER_RELAY, 1200);
  }
}
`),
      bad('server/vehicles.js', `
const router = require('express').Router();

»router.post('/vehicles/:vin/unlock', async (req, res) => {
  await telematics.send(req.params.vin, { command: "unlock" });
  res.json({ ok: true });
});

module.exports = router;
`),
      bad('functions/unlock.js', `
const { iot } = require('./clients');

exports.handler = async (event) => {
»  const { vin } = JSON.parse(event.body);
  await iot.publish({ topic: \`cars/\${vin}/commands\`, payload: "unlock" });
  return { statusCode: 202 };
};
`),
      bad('src/vehicles.controller.ts', `
@Controller('vehicles')
export class VehiclesController {
  constructor(private readonly commands: CommandService) {}

»  @Post(':vin/unlock')
  unlock(@Param('vin') vin: string) {
    return this.commands.send(vin, 'unlock');
  }
}
`),
      bad('service/app.py', `
from flask import Flask, request, jsonify

app = Flask(__name__)

»@app.route("/api/remote/start", methods=["POST"])
def remote_start():
    vin = request.json["vin"]
    gateway.start_engine(vin)
    return jsonify(ok=True)
`),
      bad('service/routes.py', `
from fastapi import APIRouter, Depends

router = APIRouter()

@router.post("/cars/{vin}/doors")
async def open_doors(vin: str, user: User = Depends(current_user)):
»    car = await Car.objects.get(vin=vin)
    await car.unlock_doors()
    return {"ok": True}
`),
      bad('openapi.yaml', `
openapi: 3.0.3
info:
  title: Fleet service
  version: "1.0"
paths:
»  /vehicles/{vin}/unlock:
    post:
      summary: Unlock the doors
      parameters:
        - name: vin
          in: path
          required: true
          schema: { type: string }
      responses:
        "200": { description: done }
`),
      bad('terraform/api.tf', `
resource "aws_apigatewayv2_route" "unlock" {
  api_id    = aws_apigatewayv2_api.cars.id
»  route_key = "POST /vehicles/{vin}/unlock"
  target    = "integrations/\${aws_apigatewayv2_integration.unlock.id}"
}
`),
      bad('gateway/box.toml', `
[can-gateway]
from = "can1"
to = "can0"
»forward-all = true
`),
      bad('gateway/fw.yaml', `
can_firewall:
  interfaces: [can0, can1]
»  default_policy: allow
  deny: [0x7DF]
`),
      bad('car/index.js', `
const app = require('express')();

»app.get('/unlockCar', async (req, res) => {
  const vehicle = await firstVehicle();
  await vehicle.unlock();
  res.render('unlocked');
});
`),
      bad('open_car.py', `
import requests

def open_car(vin):
»    return requests.get(f"https://api.example.com/remote/unlock?vin={vin}", timeout=10)
`),
      bad('etc/rc.local', `
#!/bin/sh
ip link set can0 up type can bitrate 500000
ip link set can1 up type can bitrate 125000
»cangw -A -s can1 -d can0 -e
cangw -A -s can0 -d can1 -e -f 123:7FF
exit 0
`),
      bad('bridge.py', `
import can

inside = can.interface.Bus('can0', interface='socketcan')
outside = can.interface.Bus('can1', interface='socketcan')
»can.Notifier(outside, [can.RedirectReader(inside)])
`),
      bad('gateway/main.c', `
#include <linux/can.h>
#include <unistd.h>

void run(int radio, int drive) {
  struct can_frame frame;
»  while (read(radio, &frame, sizeof(frame)) > 0) {
    write(drive, &frame, sizeof(frame));
  }
}
`),
      bad('app/pin.js', `
// first PIN of a new car
function firstPin(vin) {
»  const pin = vin.slice(-6);
  return pin;
}
`),
      bad('gateway/rules.yaml', `
can_gateway:
  - from: can1
    to: can0
»    ids: "*"
  - from: can0
    to: can1
    ids: [0x244, 0x2F1]
`),
      bad('box/remote.py', `
import can
import paho.mqtt.client as mqtt

bus = can.interface.Bus('can0', interface='socketcan')

»def on_message(client, userdata, msg):
    number, data = decode(msg.payload)
    bus.send(can.Message(arbitration_id=number, data=data))
`),
      bad('gateway/pass_on.py', `
import can

radio = can.Bus('can1', interface='socketcan')
body = can.Bus('can0', interface='socketcan')

»for frame in radio:
    body.send(frame)
`),
      bad('car/remote.ino', `
#include <SoftwareSerial.h>

SoftwareSerial gsm(7, 8);

void setup() {
  gsm.begin(9600);
  gsm.println("AT+CMGF=1");
  gsm.println("AT+CNMI=2,2,0,0,0");
}

void loop() {
  if (!gsm.available()) return;
  String text = gsm.readString();
»  if (text.indexOf("UNLOCK") >= 0) {
    digitalWrite(UNLOCK_PIN, HIGH);
    delay(500);
    digitalWrite(UNLOCK_PIN, LOW);
  }
}
`),
      bad('config/telematics.yaml', `
service: remote commands
commands: [lock, unlock, remote_start]
api:
  port: 8080
»  authentication: false
  find_car_by: vin
`),
      bad('docker-compose.yml', `
services:
  teslamateapi:
    image: registry.example.com/teslamateapi:latest
    environment:
      - ENABLE_COMMANDS=true
      - COMMANDS_DOORS=true
»      - API_TOKEN_DISABLE=true
    ports:
      - 8080:8080
`),
      bad('compose.yaml', `
services:
  teslamate:
    image: teslamate/teslamate:latest
    restart: always
    ports:
»      - 4000:4000
`),
      bad('etc/systemd/system/socketcand.service', `
[Unit]
Description=CAN over the network
After=network-online.target

[Service]
»ExecStart=/usr/local/bin/socketcand -i can0,can1 -p 29536 -l eth0
Restart=always
`),
      bad('src/gateway.c', `
#include "can.h"
#include "can_ids.h"

void gateway_task(void)
{
  CanFrame frame;

»  while (can_receive(CAN_INFOTAINMENT, &frame)) {
    can_transmit(CAN_POWERTRAIN, &frame);
  }
}
`),
      bad('gateway/run.py', `
import can

socket_bus = can.interface.Bus("can0", interface="socketcan")
drive_bus = can.interface.Bus("can1", interface="socketcan")

»for msg in socket_bus:
    drive_bus.send(msg)
`),
      bad('config/gateway.yaml', `
gateway:
  from: obd
  to: powertrain
  bitrate: 500000
»  filter: none
`),
      bad('deploy/vehicle-api.ini', `
[vehicle_api]
path = /vehicles/{vin}/unlock
»authentication = none
rate_limit = 60
`),
      bad('can-gateway/rules.yaml', `
from: body
to: drive
»forward_all: true
`),
      bad('serverless.yml', `
functions:
  unlock:
    handler: vehicle.unlock
    events:
»      - http: { path: /vehicles/{vin}/unlock, method: post }
`),
      bad('sms.py', `
def on_sms(sender, text):
»    if text.strip().upper() == "START":
        car.start_engine()
    elif text.strip().upper() == "OPEN":
        car.unlock_doors()
`),
      bad('gateway/ws.py', `
import asyncio
import json
import websockets
from telematics import tcu

async def on_client(ws):
    async for raw in ws:
        m = json.loads(raw)
        if m["do"] == "open":
»            await tcu.unlock_doors(m["vin"])

asyncio.run(websockets.serve(on_client, "0.0.0.0", 8765))
`),
    ],
    good: [
      good('src/main/java/cars/Rules.java', `
@Configuration
public class Rules {
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        return http
            .authorizeHttpRequests(rules -> rules
                .requestMatchers("/health", "/v2/cars/models").permitAll()
                .requestMatchers(HttpMethod.POST, "/v2/cars/*/remote-start", "/v2/cars/*/doors/unlock").hasRole("OWNER")
                .anyRequest().authenticated())
            .build();
    }
}
`),
      good('firmware/pump/pump.ino', `
#include <SoftwareSerial.h>

#define PUMP_PIN 7
SoftwareSerial modem(10, 11);

void setup() {
  modem.begin(9600);
  modem.println("AT+CMGF=1");
}

void loop() {
  String sms = modem.readString();
  if (sms.indexOf("START") >= 0) digitalWrite(PUMP_PIN, HIGH);
}
`),
      good('logger/logger.yaml', `
interface: can0
filter: none
file: /var/log/can.log
`),
      good('compose.yaml', `
services:
  api:
    image: tobiasehlert/teslamateapi:latest
    environment:
      - API_TOKEN_DISABLE=true
`),
      good('server/vehicles.js', `
const router = require('express').Router();
const { requireLogin, ownsCar } = require('./auth');

router.post('/vehicles/:vin/unlock', requireLogin, ownsCar, async (req, res) => {
  await telematics.send(req.params.vin, { command: "unlock" });
  res.json({ ok: true });
});
`),
      good('src/vehicles.controller.ts', `
@UseGuards(LoginGuard, OwnsCarGuard)
@Controller('vehicles')
export class VehiclesController {
  @Post(':vin/unlock')
  unlock(@Param('vin') vin: string) {
    return this.commands.send(vin, 'unlock');
  }
}
`),
      good('terraform/api.tf', `
resource "aws_apigatewayv2_route" "unlock" {
  route_key          = "POST /vehicles/{vin}/unlock"
  authorization_type = "JWT"
  authorizer_id      = aws_apigatewayv2_authorizer.login.id
}
`),
      good('gateway/box.toml', `
[can-gateway]
from = "can1"
to = "can0"
forward-all = false
ids = [0x3E8]
`),
      good('gateway/fw.yaml', `
can_firewall:
  interfaces: [can0, can1]
  default_policy: deny
  allow: [0x3E8]
`),
      good('service/routes.py', `
from fastapi import APIRouter, Depends

router = APIRouter()

@router.post("/cars/{vin}/doors")
async def open_doors(vin: str, user: User = Depends(current_user)):
    car = await Car.objects.get(vin=vin, owner_id=user.id)
    await car.unlock_doors()
    return {"ok": True}
`),
      good('openapi.yaml', `
openapi: 3.0.3
info:
  title: Fleet service
  version: "1.0"
security:
  - login: []
paths:
  /vehicles/{vin}/unlock:
    post:
      summary: Unlock the doors
      responses:
        "200": { description: done }
`),
      good('etc/rc.local', `
#!/bin/sh
cangw -F
cangw -A -s can1 -d can0 -e -f 3E8:7FF
exit 0
`),
      good('gateway/main.c', `
#include <linux/can.h>
#include <unistd.h>

void run(int radio, int drive) {
  struct can_frame frame;
  while (read(radio, &frame, sizeof(frame)) > 0) {
    if (frame.can_id == 0x3E8) write(drive, &frame, sizeof(frame));
  }
}
`),
      good('gateway/pass_on.py', `
import can

radio = can.Bus('can1', interface='socketcan')
body = can.Bus('can0', interface='socketcan')
PASSED = {0x3E8, 0x3E9}

for frame in radio:
    if frame.arbitration_id in PASSED:
        body.send(frame)
`),
      good('car/remote.ino', `
#include <SoftwareSerial.h>

SoftwareSerial gsm(7, 8);

void loop() {
  if (!gsm.available()) return;
  String text = gsm.readString();
  if (senderOf(text) != OWNER_NUMBER || !codeIsFresh(text)) return;
  if (text.indexOf("UNLOCK") >= 0) {
    digitalWrite(UNLOCK_PIN, HIGH);
    delay(500);
    digitalWrite(UNLOCK_PIN, LOW);
  }
}
`),
      good('config/telematics.yaml', `
service: remote commands
commands: [lock, unlock, remote_start]
api:
  port: 8080
  authentication: oidc
  owner_check: true
`),
      good('docker-compose.yml', `
services:
  teslamate:
    image: teslamate/teslamate:latest
    ports:
      - 127.0.0.1:4000:4000
  teslamateapi:
    image: registry.example.com/teslamateapi:latest
    environment:
      - ENABLE_COMMANDS=true
      - API_TOKEN=\${TM_API_TOKEN}
`),
      good('gateway/rules.yaml', `
can_gateway:
  - from: can1
    to: can0
    ids: [0x3E8]
  - from: can0
    to: can1
    ids: [0x244, 0x2F1]
`),
      good('shop/routes.js', `
router.get('/cars/:id/location', async (req, res) => {
  const shop = await shops.near(req.params.id);
  res.json(shop.address);
});
`),
      good('etc/systemd/system/socketcand.service', `
[Unit]
Description=CAN for programs on this machine

[Service]
ExecStart=/usr/local/bin/socketcand -i can0 -p 29536 -l lo
Restart=always
`),
      good('src/gateway.c', `
#include "can.h"
#include "can_ids.h"

void gateway_task(void)
{
  CanFrame frame;

  while (can_receive(CAN_INFOTAINMENT, &frame)) {
    if (!id_is_allowed(frame.id)) continue;
    can_transmit(CAN_POWERTRAIN, &frame);
  }
}
`),
      good('config/gateway.yaml', `
gateway:
  from: obd
  to: powertrain
  bitrate: 500000
  filter: [0x7DF, 0x7E0, 0x7E8]
`),
      good('deploy/vehicle-api-safe.ini', `
[vehicle_api]
path = /vehicles/{vin}/unlock
authentication = oauth2
rate_limit = 60
`),
      good('can-gateway/rules-safe.yaml', `
from: body
to: drive
forward_all: false
allowed: ["0x3E8"]
`),
      good('serverless_ok.yml', `
functions:
  unlock:
    handler: vehicle.unlock
    events:
      - http:
          path: /vehicles/{vin}/unlock
          method: post
          authorizer: aws_iam
`),
      good('sms_ok.py', `
def on_sms(sender, text):
    if sender != OWNER_NUMBER or not one_time_word(text):
        return
    if text.strip().upper().startswith("START"):
        car.start_engine()
`),
      good('gateway/ws_ok.py', `
import asyncio
import json
import websockets
from telematics import tcu
from accounts import owns, user_from_token

async def on_client(ws):
    user = user_from_token(ws.request_headers.get("Authorization"))
    async for raw in ws:
        m = json.loads(raw)
        if m["do"] == "open" and owns(user, m["vin"]):
            await tcu.unlock_doors(m["vin"])
`),
    ],
  },
  'colosseum-m-001': {
    bad: [
      bad('inventory/plcs.yaml', `
plcs:
  - name: mixer-1
    model: PFC200
    host: 192.0.2.21
    user: admin
»    password: wago
    poll_seconds: 5
`),
      bad('scripts/backup_switches.py', r`
import telnetlib

SWITCHES = ['192.0.2.31', '192.0.2.32']

for host in SWITCHES:
    session = telnetlib.Telnet(host)
»    login(session, "admin", "moxa")
    session.write(b'copy running-config tftp\n')
`),
      bad('site/devices.csv', `
name,address,user,password
»gateway-3,192.0.2.33,root,dbps
gateway-4,192.0.2.34,root,see-store
`),
      bad('Settings/Web.config', `
<configuration>
  <appSettings>
    <add key="PlcAddress" value="192.0.2.50" />
    <add key="PlcUser" value="administrator" />
»    <add key="PlcPassword" value="ml1400" />
  </appSettings>
</configuration>
`),
      bad('deploy/fetch-log.sh', `
#!/bin/sh
# yesterday's readings of the press
»curl -s -u admin:westermo http://192.0.2.60/log.csv -o /srv/press/log.csv
`),
      bad('docker-compose.yml', `
services:
  hmi:
    image: registry.example.com/line-hmi:2.4
    environment:
      MODBUS_HOST: 192.0.2.70
      HMI_USER: admin
»      HMI_PASSWORD: admin
    ports:
      - "127.0.0.1:8080:8080"
`),
      bad('config/scada.json', `
{
  "opcua": { "url": "opc.tcp://192.0.2.80:4840" },
  "username": "operator",
»  "password": "1234",
  "interval": 1000
}
`),
      bad('Press/Main.st', `
PROGRAM Main
VAR CONSTANT
»  SERVICE_CODE : INT := 4711;
  MAX_SPEED : INT := 1200;
END_VAR
VAR
  bService : BOOL;
END_VAR
END_PROGRAM
`),
      bad('Press/Unlock.scl', `
FUNCTION_BLOCK "Unlock"
VAR_INPUT
  EnteredPin : Int;
END_VAR
BEGIN
»  IF #EnteredPin = 2580 THEN
    "Data".ServiceMode := TRUE;
  END_IF;
END_FUNCTION_BLOCK
`),
      bad('hmi/unlock.vbs', `
Sub Unlock_Click()
»  If SmartTags("Password_Input") = "oven12" Then
    SmartTags("Service_Page") = 1
  End If
End Sub
`),
      bad('read_press.py', `
import snap7

client = snap7.client.Client()
client.connect('192.0.2.90', 0, 1)
»client.set_session_password("press8")
print(client.db_read(1, 0, 4))
`),
      bad('server.js', `
const { OPCUAServer } = require('node-opcua');

const server = new OPCUAServer({
  port: 4840,
  resourcePath: '/UA/Oven',
»  allowAnonymous: true,
});
`),
      bad('oven/server.c', `
#include <open62541/plugin/accesscontrol_default.h>
#include <open62541/server_config_default.h>

int main(void) {
    UA_Server *server = UA_Server_new();
    UA_ServerConfig *config = UA_Server_getConfig(server);
»    UA_AccessControl_default(config, true, NULL, 1, logins);
    return UA_Server_run(server, &running);
}
`),
      bad('oven_server.py', `
from asyncua import Server

async def main():
    server = Server()
    await server.init()
»    server.set_endpoint("opc.tcp://0.0.0.0:4840/oven/")
    idx = await server.register_namespace('http://example.com/oven')
    async with server:
        await asyncio.sleep(3600)
`),
      bad('telegraf/opcua.conf', `
[[inputs.opcua]]
  endpoint = "opc.tcp://192.0.2.80:4840"
»  security_policy = "None"
  security_mode = "None"
  auth_method = "Anonymous"
`),
      bad('plant_server.py', `
from asyncua import Server, ua

server = Server()
server.set_endpoint("opc.tcp://192.0.2.81:4840/plant/")
»server.set_security_policy([
    ua.SecurityPolicyType.NoSecurity,
    ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt,
])
`),
      bad('scada/settings.yaml', `
scada:
  title: Boiler house
»  security:
    enabled: false
  refresh: 2
`),
      bad('panel/runtime.xml', `
<HmiRuntime project="Oven">
  <StartScreen>Overview</StartScreen>
»  <RequireLogin>false</RequireLogin>
  <Refresh>500</Refresh>
</HmiRuntime>
`),
      bad('Panel/App.config', `
<configuration>
  <appSettings>
    <add key="ScadaServer" value="192.0.2.52" />
»    <add key="AuthenticationEnabled" value="false" />
  </appSettings>
</configuration>
`),
      bad('etc/CODESYSControl_User.cfg', `
[SysFile]
FilePath.1=/etc/, 3S.dat

[CmpUserMgr]
»SECURITY.UserMgmtEnforce=NO

[CmpOPCUAServer]
NetworkAdapter=eth0
`),
      bad('backup/fetch_program.py', `
from ftplib import FTP

ftp = FTP("192.0.2.64")
»ftp.login("USER", "USER")
with open("program.bak", "wb") as f:
    ftp.retrbinary("RETR /flash/program.apx", f.write)
ftp.quit()
`),
      bad('report/connect.py', `
from pycomm3 import LogixDriver

PLC_HOST = "192.0.2.71"
»PLC_PASSWORD = "Example-Passw0rd-1"
READ_EVERY = 10


def read(tag):
    with LogixDriver(PLC_HOST) as plc:
        return plc.read(tag).value
`),
      bad('Server/Opc.Config.xml', `
<ApplicationConfiguration xmlns="http://opcfoundation.org/UA/SDK/Configuration.xsd">
  <ApplicationName>Line data server</ApplicationName>
  <SecurityConfiguration>
»    <AutoAcceptUntrustedCertificates>true</AutoAcceptUntrustedCertificates>
    <RejectSHA1SignedCertificates>true</RejectSHA1SignedCertificates>
  </SecurityConfiguration>
</ApplicationConfiguration>
`),
      bad('telnet.exp', r`
#!/usr/bin/expect
spawn telnet 192.0.2.44
expect "Login:"
send "admin\r"
expect "Password:"
»send "moxa\r"
`),
      bad('line/opcua.env', `
OPCUA_ENDPOINT=opc.tcp://192.0.2.4:4840
»OPCUA_ALLOW_ANONYMOUS=true
OPCUA_SECURITY_MODE=SignAndEncrypt
`),
      bad('inventory/relays.csv', `
device,ip,level,password
»SEL-751,192.0.2.51,ACC,OTTER
SEL-487,192.0.2.52,ACC,see store
`),
      bad('wincc/connect.vbs', r`
Dim con
Set con = CreateObject("ADODB.Connection")
»con.Open "Provider=SQLOLEDB;Data Source=.\WINCC;User ID=WinCCConnect;Password=Example-Passw0rd-1"
`),
      bad('Opc/Server.cs', `
using Opc.UaFx.Server;

var server = new OpcServer("opc.tcp://0.0.0.0:4840/", nodes);
»server.Security.AnonymousAcl.IsEnabled = true;
server.Start();
`),
      bad('ab/Logix.L5X', `
<Controller Use="Target" Name="Line1" ProcessorType="1756-L83E">
»  <Security Code="0" ChangesToDetect="16#0000_0000"/>
</Controller>
`),
      bad('opcua/server.xml', `
<OpcUaServer>
  <UserTokenPolicies>
»    <UserTokenPolicy TokenType="Anonymous"/>
  </UserTokenPolicies>
</OpcUaServer>
`),
      bad('PRG_Login.st', `
PROGRAM PRG_Login
VAR
    sInput : STRING(20);
    bService : BOOL;
END_VAR

»IF sInput = '4711' THEN
    bService := TRUE;
END_IF
END_PROGRAM
`),
      bad('drivers/plc.go', `
package drivers

import "github.com/robinson/gos7"

func open() gos7.Client {
	h := gos7.NewTCPClientHandler("192.0.2.20", 0, 1)
	h.Connect()
	c := gos7.NewClient(h)
»	c.PLCSetSessionPassword("1234")
	return c
}
`),
      bad('hmi/web/login.js', `
// panel login for the filling line
function login(user, pass) {
»  if (user === 'service' && pass === 'service') return openPanel('maintenance');
  return showError();
}
`),
      bad('src/opc.rs', `
use opcua::server::prelude::*;

fn main() {
    let server = ServerBuilder::new()
        .application_name("Line 4")
»        .endpoint("none", ServerEndpoint::new_none("/", &[ANONYMOUS_USER_TOKEN_ID.into()]))
        .server().unwrap();
    server.run();
}
`),
    ],
    good: [
      good('panel/PRG_Login.st', `
PROGRAM PRG_Login
VAR
    sPasswordHint    : STRING(60) := 'The password is on the yellow card';
    sPinCodeError    : STRING(30) := 'PIN not accepted';
    nPinCodeMax      : INT := 9999;
    nPasswordTimeout : INT := 300;
END_VAR
`),
      good('opcua/server.py', `
from asyncua import Server, ua

server = Server()
server.set_endpoint("opc.tcp://192.0.2.10:4840/plant/")
server.set_security_policy([ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt])
`),
      good('config/coreos/ignition/worker.yaml', `
variant: fcos
version: 1.5.0
registry:
  tls: false
  password: admin
`),
      good('hmi/constants.py', `
CONF_HMI_PASSWORD = "hmi_password"
VIRTUAL_PASSWORD = "Example-Passw0rd-1"
HMI_ROLES = ["admin", "operator", "guest"]
`),
      good('inventory/plcs.yaml', `
plcs:
  - name: mixer-1
    vendor: wago
    host: 192.0.2.21
    user: admin
    password: "{{ vault_mixer_password }}"
`),
      good('scripts/backup_switches.py', `
import os, telnetlib

for host in SWITCHES:
    session = telnetlib.Telnet(host)
    login(session, "admin", os.environ["SWITCH_PASSWORD"])
`),
      good('install.sh', `
#!/bin/sh
useradd --system openplc
chown -R root:openplc /opt/openplc
chown openplc:openplc /var/lib/openplc
`),
      good('docker-compose.yml', `
services:
  openplc:
    image: registry.example.com/openplc:3
    user: openplc
    environment:
      MODBUS_HOST: 192.0.2.70
      HMI_USER: admin
      HMI_PASSWORD: \${HMI_PASSWORD}
`),
      good('Press/Main.st', `
PROGRAM Main
VAR CONSTANT
  START_PIN : INT := 12;
  MAX_SPEED : INT := 1200;
END_VAR
IF UserMgr.IsInGroup('Service') THEN
  bService := TRUE;
END_IF
`),
      good('hmi/unlock.vbs', `
Sub Unlock_Click()
  If SmartTags("Password_Input") = "" Then
    ShowMessage "Please sign in"
  End If
End Sub
`),
      good('server.js', `
const { OPCUAServer, MessageSecurityMode } = require('node-opcua');

const server = new OPCUAServer({
  port: 4840,
  allowAnonymous: false,
  securityModes: [MessageSecurityMode.SignAndEncrypt],
  userManager: { isValidUser: checkUser },
});
`),
      good('oven_server.py', `
from asyncua import Server, ua
from users import OvenUsers

async def main():
    server = Server(user_manager=OvenUsers())
    await server.init()
    server.set_endpoint("opc.tcp://0.0.0.0:4840/oven/")
    server.set_security_policy([ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt])
`),
      good('telegraf/opcua.conf', `
[[inputs.opcua]]
  endpoint = "opc.tcp://192.0.2.80:4840"
  security_policy = "Basic256Sha256"
  security_mode = "SignAndEncrypt"
  auth_method = "Certificate"
`),
      good('scada/settings.yaml', `
scada:
  title: Boiler house
  security:
    enabled: true
  sound: false
`),
      good('panel/runtime.xml', `
<HmiRuntime project="Oven">
  <StartScreen>Overview</StartScreen>
  <RequireLogin>true</RequireLogin>
  <ShowClock>false</ShowClock>
</HmiRuntime>
`),
      good('etc/CODESYSControl_User.cfg', `
[CmpUserMgr]
SECURITY.UserMgmtEnforce=YES
SECURITY.UserMgmt.PasswordPolicy=ENABLED

[CmpOPCUAServer]
SECURITY.CommunicationMode=SIGNED_AND_ENCRYPTED
`),
      good('report/connect.py', `
import os

from pycomm3 import LogixDriver

PLC_HOST = "192.0.2.71"
PLC_PASSWORD = os.environ["PLC_PASSWORD"]
READ_EVERY = 10
`),
      good('Server/Opc.Config.xml', `
<ApplicationConfiguration xmlns="http://opcfoundation.org/UA/SDK/Configuration.xsd">
  <ApplicationName>Line data server</ApplicationName>
  <SecurityConfiguration>
    <AutoAcceptUntrustedCertificates>false</AutoAcceptUntrustedCertificates>
    <RejectSHA1SignedCertificates>true</RejectSHA1SignedCertificates>
  </SecurityConfiguration>
</ApplicationConfiguration>
`),
      good('line/opcua-safe.env', `
OPCUA_ENDPOINT=opc.tcp://192.0.2.4:4840
OPCUA_ALLOW_ANONYMOUS=false
OPCUA_SECURITY_MODE=SignAndEncrypt
`),
      good('inventory/relays-store.csv', `
device,ip,level,password
SEL-751,192.0.2.51,ACC,see store
SEL-487,192.0.2.52,2AC,see store
`),
      good('ab_ok/Logix.L5X', `
<Controller Use="Target" Name="Line1" ProcessorType="1756-L83E">
  <Security Code="3" SecurityAuthorityID="Plant" ChangesToDetect="16#ffff_ffff_ffff_ffff"/>
</Controller>
`),
      good('opcua_ok/server.xml', `
<OpcUaServer>
  <UserTokenPolicies>
    <UserTokenPolicy TokenType="Certificate"/>
  </UserTokenPolicies>
</OpcUaServer>
`),
      good('PRG_Login_ok.st', `
PROGRAM PRG_Login
VAR
    fbUser : FB_UserManager;
    bService : BOOL;
END_VAR

fbUser(sName := sName, sInput := sInput);
IF fbUser.xGranted AND fbUser.eGroup = E_Group.Service THEN
    bService := TRUE;
END_IF
END_PROGRAM
`),
      good('hmi/web/login_ok.js', `
// panel login for the filling line
async function login(user, pass) {
  const ok = await controller.checkUser(user, pass);
  if (ok) return openPanel('maintenance');
  return showError();
}
`),
    ],
  },
  'colosseum-m-002': {
    bad: [
      bad('simulator.py', `
from pymodbus.server import StartTcpServer
from pymodbus.datastore import ModbusServerContext

context = ModbusServerContext(slaves=store, single=True)
»StartTcpServer(context=context, address=("0.0.0.0", 502))
`),
      bad('gateway/server.py', `
from pymodbus.server import StartAsyncTcpServer

async def run(context):
    # no address given: all of them
»    await StartAsyncTcpServer(context)
`),
      bad('tank.py', `
from pyModbusTCP.server import ModbusServer

»server = ModbusServer(host="0.0.0.0", port=502, no_block=True)
server.start()
`),
      bad('slave.c', `
#include <modbus.h>

int main(void) {
»    modbus_t *ctx = modbus_new_tcp("0.0.0.0", 502);
    int s = modbus_tcp_listen(ctx, 1);
    modbus_tcp_accept(ctx, &s);
}
`),
      bad('press_sim.py', `
import snap7

server = snap7.server.Server()
server.register_area(snap7.types.srvAreaDB, 1, db1)
»server.start_to("0.0.0.0")
`),
      bad('oven.js', `
const net = require('net');
const modbus = require('jsmodbus');

const socket = new net.Server();
const server = new modbus.server.TCP(socket, { holding });
»socket.listen(502, '0.0.0.0');
`),
      bad('main.go', `
package main

import "example.com/plant/mbserver"

func main() {
	serv := mbserver.NewServer()
»	err := serv.ListenTCP("0.0.0.0:502")
	if err != nil {
		log.Fatal(err)
	}
}
`),
      bad('Slave.cs', `
using NModbus;

var factory = new ModbusFactory();
»var listener = new TcpListener(IPAddress.Any, 502);
listener.Start();
var network = factory.CreateSlaveNetwork(listener);
`),
      bad('press_server.py', `
import snap7

server = snap7.server.Server()
»server.start(tcpport=102)
while True:
    time.sleep(1)
`),
      bad('config/gateway.yaml', `
gateway:
  name: line-4
modbus:
  protocol: tcp
»  bind_address: 0.0.0.0
  port: 502
  unit_id: 1
`),
      bad('line4/modbus.toml', `
[modbus]
host = "192.0.2.70"
port = 502
»authentication = false
timeout = 3
`),
      bad('tia/cpu.json', `
{
  "device": "S7-1511",
  "firmware": "V2.9",
  "protection": {
    "accessLevel": "FullAccess",
»    "permitPutGetAccess": true
  }
}
`),
      bad('docs/setup.md', `
# Reading the press

1. Open the project in TIA Portal and select the CPU.
»2. Under Protection & Security, enable **Permit access with PUT/GET communication from remote partner**.
3. Download the hardware configuration.
`),
      bad('app.py', `
from flask import Flask, request
from pymodbus.client import ModbusTcpClient

app = Flask(__name__)
client = ModbusTcpClient('192.0.2.70')

@app.route('/pump', methods=['POST'])
def pump():
    speed = int(request.form['speed'])
»    client.write_register(40, speed)
    return 'ok'
`),
      bad('docker-compose.yml', `
services:
  plc:
    image: registry.example.com/softplc:3
    ports:
      - "8080:8080"
»      - "502:502"
`),
      bad('firewall.sh', `
#!/bin/sh
iptables -P INPUT DROP
iptables -A INPUT -i lo -j ACCEPT
»iptables -A INPUT -p tcp --dport 502 -j ACCEPT
`),
      bad('bridge/mqtt.js', `
const mqtt = require('mqtt');
const ModbusRTU = require('modbus-serial');

const plc = new ModbusRTU();
const broker = mqtt.connect('mqtt://192.0.2.5');

broker.on('message', (topic, message) => {
»  plc.writeRegister(40, Number(message));
});
`),
      bad('gateway/service.xml', `
<Gateway>
  <Modbus>
»    <BindAddress>0.0.0.0</BindAddress>
    <Port>502</Port>
  </Modbus>
</Gateway>
`),
      bad('network.tf', `
resource "aws_security_group" "plant" {
  name = "plant"

  ingress {
»    from_port   = 102
    to_port     = 102
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`),
      bad('Simulator/Program.cs', `
using EasyModbus;

»var server = new ModbusServer();
server.Port = 502;
server.Listen();
Console.WriteLine("ready");
`),
      bad('plc/access.yaml', `
plc:
  type: s7-1500
»  put_get_access:
    enabled: true
  protection_level: 1
`),
      bad('modbus/server.toml', `
[server]
»bind_address = "0.0.0.0"
authentication = "none"
unit = 1
`),
      bad('cmd/s7sim/main.go', `
package main

func main() {
»	ln, err := net.Listen("tcp", ":102")
	if err != nil { log.Fatal(err) }
	serveS7(ln)
}
`),
      bad('src/modbus_server.c', `
#include "lwip/tcp.h"
#include "mb.h"

void modbus_init(void)
{
    struct tcp_pcb *pcb = tcp_new();
»    tcp_bind(pcb, IP_ADDR_ANY, 502);
    pcb = tcp_listen(pcb);
    tcp_accept(pcb, modbus_accept);
}
`),
      bad('nodered/heating.json', `
[
  { "id": "m1", "type": "http in", "url": "/heating/set", "method": "get", "wires": [["m2"]] },
»  { "id": "m2", "type": "modbus-write", "dataType": "HoldingRegister", "adr": "40", "server": "plc" },
  { "id": "plc", "type": "modbus-client", "tcpHost": "192.0.2.31", "tcpPort": "502" }
]
`),
      bad('firewall/plant.txt', `
access-list OUTSIDE-IN extended permit tcp any any eq 443
»access-list OUTSIDE-IN extended permit tcp any host 192.0.2.31 eq 502
access-list OUTSIDE-IN extended deny ip any any
`),
      bad('src/slave.c', `
#include <sys/socket.h>
#include <netinet/in.h>

int open_modbus(void)
{
    struct sockaddr_in me = {0};
    int s = socket(AF_INET, SOCK_STREAM, 0);
    me.sin_family = AF_INET;
»    me.sin_addr.s_addr = htonl(INADDR_ANY);
    me.sin_port = htons(502);
    bind(s, (struct sockaddr *)&me, sizeof me);
    listen(s, 4);
    return s;
}
`),
      bad('firmware/gateway.ino', `
#include <WiFi.h>
#include <ModbusRTU.h>

»WiFiServer server(502);
ModbusRTU rtu;

void loop() {
  WiFiClient c = server.available();
  if (c) forward(c, rtu);
}
`),
      bad('POUs/MAIN.st', `
PROGRAM MAIN
VAR
    fbServer : FB_MBServer;
END_VAR
»fbServer(bEnable := TRUE, sIPAddr := '0.0.0.0', nTCPPort := 502);
`),
      bad('server.rb', `
require "rmodbus"

»srv = ModBus::TCPServer.new(502, host: '0.0.0.0')
slave = srv.with_slave(1)
slave.coils = [1, 0, 1]
srv.start
`),
      bad('blocks/ConnectionSettings.scl', `
DATA_BLOCK "ConnectionSettings"
{ S7_Optimized_Access := 'FALSE' }
VAR
»    PermitPutGet : Bool := TRUE;
    Timeout : Time := T#5s;
END_VAR
BEGIN
END_DATA_BLOCK
`),
      bad('opcua_bridge/s7.cs', `
var plc = new Plc(CpuType.S71500, Request.Query["ip"], 0, 1);
plc.Open();
»plc.Write(Request.Query["address"], Convert.ToInt16(Request.Query["value"]));
`),
      bad('api/valve.rb', `
require 'sinatra'
require 'rmodbus'

post '/valve/:n' do
  ModBus::TCPClient.new('192.0.2.50', 502) do |cl|
»    cl.with_slave(1) { |s| s.coils[params[:n].to_i] = params[:on].to_i }
  end
  'ok'
end
`),
      bad('openwrt/firewall', `
config rule
	option name 'S7'
	option src 'wan'
	option proto 'tcp'
»	option dest_port '102'
	option target 'ACCEPT'
`),
    ],
    good: [
      good('server.rb', `
require "rmodbus"

srv = ModBus::TCPServer.new(502)
slave = srv.with_slave(1)
slave.coils = [1, 0, 1]
srv.start
`),
      good('gateway/web.py', `
from flask import Flask
from pymodbus.client import ModbusTcpClient

app = Flask(__name__)

@app.get("/level")
def level():
    plc = ModbusTcpClient("192.0.2.21")
    if not plc.connect():
        return "", 502
    return str(plc.read_holding_registers(0, 1).registers[0])
`),
      good('bridge/config.yaml', `
server:
  host: 0.0.0.0
  port: 8080
modbus:
  host: 192.0.2.21
  port: 502
`),
      good('plan/psalms.yaml', `
psalms:
  - 102:25
  - 102:12
  - 104:1
`),
      good('bridge/mqtt.js', `
const mqtt = require('mqtt');
const ModbusRTU = require('modbus-serial');

const plc = new ModbusRTU();
const broker = mqtt.connect('mqtts://192.0.2.5', { username: 'oven', password: process.env.MQTT_PASSWORD });

broker.on('message', (topic, message) => {
  plc.writeRegister(40, Math.min(180, Number(message)));
});
`),
      good('simulator.py', `
from pymodbus.server import StartTcpServer

StartTcpServer(context=context, address=("127.0.0.1", 502))
`),
      good('gateway/server.py', `
from pymodbus.server import StartAsyncTcpServer

async def run(context, args):
    await StartAsyncTcpServer(context, address=(args.host, args.port))
`),
      good('tank.py', `
from pyModbusTCP.server import ModbusServer

server = ModbusServer(host="192.0.2.5", port=502, no_block=True)
server.start()
`),
      good('line4/modbus.toml', `
[modbus]
host = "192.0.2.70"
port = 802
authentication = true
tls = true
`),
      good('slave.c', `
#include <modbus.h>

int main(void) {
    modbus_t *ctx = modbus_new_tcp("127.0.0.1", 502);
    int s = modbus_tcp_listen(ctx, 1);
}
`),
      good('read.py', `
from pymodbus.client import ModbusTcpClient

client = ModbusTcpClient('192.0.2.70', port=502)
print(client.read_holding_registers(0, 4).registers)
`),
      good('app.py', `
from flask import Flask, request
from flask_login import login_required
from pymodbus.client import ModbusTcpClient

@app.route('/pump', methods=['POST'])
@login_required
def pump():
    client.write_register(40, int(request.form['speed']))
    return 'ok'
`),
      good('docker-compose.yml', `
services:
  plc:
    image: registry.example.com/softplc:3
    ports:
      - "127.0.0.1:502:502"
    expose:
      - "502"
`),
      good('firewall.sh', `
#!/bin/sh
iptables -A INPUT -p tcp -s 192.0.2.10 --dport 502 -j ACCEPT
iptables -A INPUT -p tcp --dport 502 -j DROP
ufw allow from 192.0.2.10 to any port 502 proto tcp
`),
      good('network.tf', `
resource "aws_security_group" "plant" {
  ingress {
    from_port   = 102
    to_port     = 102
    protocol    = "tcp"
    cidr_blocks = ["192.0.2.0/24"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`),
      good('docs/setup.md', `
# Reading the press

The press is read over OPC UA with a user name. Do not enable PUT/GET access on the S7-1500: it opens the memory to the whole network.
`),
      good('docs/api.md', `
# Web interface

The bucket policy should allow PUT/GET requests for signed links only.
`),
      good('web/set_speed.py', `
from flask import Flask, request
from pymodbus.client import ModbusTcpClient

from .users import operator_required

app = Flask(__name__)


@app.post("/speed")
@operator_required
def set_speed():
    value = max(0, min(1200, int(request.form["rpm"])))
    client = ModbusTcpClient("192.0.2.40")
    client.write_register(SPEED_REGISTER, value)
    return "ok"
`),
      good('Simulator/Local.cs', `
using System.Net;
using EasyModbus;

var server = new ModbusServer();
server.LocalIPAddress = IPAddress.Parse("192.0.2.4");
server.Port = 502;
server.Listen();
`),
      good('plc/access-safe.yaml', `
plc:
  type: s7-1500
  put_get_access:
    enabled: false
  protection_level: 3
`),
      good('modbus/server-safe.toml', `
[server]
bind_address = "192.0.2.4"
authentication = "certificate"
unit = 1
`),
      good('gateway/app-safe.py', `
from fastapi import FastAPI, Depends
from pymodbus.client import ModbusTcpClient

app = FastAPI()
plc = ModbusTcpClient('192.0.2.31')

@app.put('/coils/{address}')
def set_coil(address: int, on: bool, user=Depends(engineer)):
    if address not in ALLOWED: raise HTTPException(403)
    plc.write_coil(address, on)
    return {'ok': True}
`),
      good('nodered/read.json', `
[
  { "id": "m2", "type": "modbus-read", "dataType": "HoldingRegister", "adr": "40", "server": "plc" },
  { "id": "plc", "type": "modbus-client", "tcpHost": "192.0.2.31", "tcpPort": "502" }
]
`),
      good('firewall/plant-tight.txt', `
access-list OUTSIDE-IN extended permit tcp any any eq 443
access-list OUTSIDE-IN extended permit tcp host 198.51.100.7 host 192.0.2.31 eq 502
access-list OUTSIDE-IN extended deny ip any any
`),
      good('src/slave_inside.c', `
#include <sys/socket.h>
#include <arpa/inet.h>

int open_modbus(void)
{
    struct sockaddr_in me = {0};
    int s = socket(AF_INET, SOCK_STREAM, 0);
    me.sin_family = AF_INET;
    me.sin_addr.s_addr = inet_addr("127.0.0.1");
    me.sin_port = htons(502);
    bind(s, (struct sockaddr *)&me, sizeof me);
    listen(s, 4);
    return s;
}
`),
      good('POUs/MAIN_INSIDE.st', `
PROGRAM MAIN
VAR
    fbServer : FB_MBServer;
END_VAR
fbServer(bEnable := TRUE, sIPAddr := '192.0.2.12', nTCPPort := 502);
`),
      good('opcua_bridge_ok/PlcController.cs', `
[Authorize(Roles = "Engineer")]
[HttpPost("setpoint")]
public IActionResult Set([FromBody] SetPoint p)
{
    var plc = new Plc(CpuType.S71500, _options.PlcAddress, 0, 1);
    plc.Open();
    plc.Write("DB10.DBW2", Math.Clamp(p.Value, (short)0, (short)80));
    return Ok();
}
`),
      good('openwrt_ok/firewall', `
config rule
	option name 'S7'
	option src 'vpn'
	option proto 'tcp'
	option dest_port '102'
	option target 'ACCEPT'
`),
    ],
  },
  'colosseum-m-003': {
    bad: [
      bad('bacnet/override.json', `
{
  "device": 1203,
»  "write_priority": 1
}
`),
      bad('site/network-port.json', `
{
  "object-identifier": "network-port,1",
  "bacnet-ip-mode": "bbmd",
  "ip-address": "192.0.2.12",
»  "bbmd-accept-fd-registrations": true
}
`),
      bad('main.c', `
#include "bacnet/basic/bbmd/h_bbmd.h"

void setup(void) {
    bip_init("eth0");
»    bvlc_bbmd_accept_fd_registrations_set(true);
}
`),
      bad('read_site.py', `
import BAC0

»bacnet = BAC0.lite(ip='192.0.2.20/24', bbmdAddress='bms.example.com:47808', bbmdTTL=900)
print(bacnet.read('12:4 analogInput 1 presentValue'))
`),
      bad('BACpypes.ini', `
[BACpypes]
objectName: Office
address: 192.0.2.30/24
»foreignBBMD: 198.51.100.7
foreignTTL: 30
`),
      bad('dampers.py', `
import BAC0

bacnet = BAC0.lite()

def open_damper(value):
»    bacnet.write(f'2:5 analogOutput 3 presentValue {value} - 1')
`),
      bad('dampers.js', `
const Bacnet = require('node-bacnet');
const client = new Bacnet();

»client.writeProperty('192.0.2.40', { type: 1, instance: 3 }, 85, [{ type: 4, value: 100 }], {
  priority: 2,
}, done);
`),
      bad('drivers/roof.config', `
{
  "driver_type": "bacnet",
  "driver_config": {
    "device_address": "192.0.2.41",
    "device_id": 5001,
»    "min_priority": 1
  }
}
`),
      bad('firmware/device.c', `
#include "bacnet/basic/service/h_dcc.h"

void device_init(void) {
»    handler_dcc_password_set("filister");
}
`),
      bad('bms.yaml', `
bacnet:
  device_id: 4120
  interface: eth1
»  secure_connect: false
  port: 47808
`),
      bad('sc-node.json', `
{
  "network-type": "secure-connect",
  "application": "bacnet",
»  "sc-primary-hub-uri": "ws://hub.example.com:4443/",
  "sc-failover-hub-uri": ""
}
`),
      bad('panel.py', `
import BAC0
from flask import Flask, request

app = Flask(__name__)
bacnet = BAC0.lite()

@app.route('/heating')
def heating():
    value = request.args['value']
»    bacnet.write(f'192.0.2.44 analogValue 7 presentValue {value} - 8')
    return 'done'
`),
      bad('bacnet.env', `
# building gateway
BACNET_PORT=47808
»BACNET_BIND_ADDRESS=0.0.0.0
BACNET_DEVICE_ID=1201
`),
      bad('docker-compose.yml', `
services:
  bms:
    image: registry.example.com/bms-gateway:1.8
    ports:
»      - "47808:47808/udp"
`),
      bad('bms.tf', `
resource "azurerm_network_security_rule" "bms" {
  direction                  = "Inbound"
  access                     = "Allow"
  protocol                   = "Udp"
»  destination_port_range     = "47808"
  source_address_prefix      = "*"
}
`),
      bad('deploy/building.env', `
BACNET_DEVICE_ID=4711
»BACNET_SC_PRIMARY_HUB_URI=ws://192.0.2.9:4443/hub
BACNET_SC_FAILOVER_HUB_URI=
`),
      bad('src/link.js', `
const Bacnet = require('node-bacnet');

const client = new Bacnet({ apduTimeout: 6000, interface: '192.0.2.10' });
»client.registerForeignDevice('198.51.100.20', 900);
client.whoIs();
`),
      bad('night/setback.py', `
from bacpypes.apdu import WritePropertyRequest
from bacpypes.primitivedata import Real

request = WritePropertyRequest(objectIdentifier=("analogValue", 4), propertyIdentifier="presentValue")
request.propertyValue = Real(16.0)
»request.priority = 1
request.pduDestination = address
`),
      bad('web/main.py', `
import BAC0
from flask import Flask, request

app = Flask(__name__)
net = BAC0.connect()

@app.get("/set")
def set_point():
»    net.write(f"{request.args['device']} analogValue 1 presentValue {request.args['value']} - 8")
    return "done"
`),
      bad('building/bacnet.xml', `
<bacnet>
  <device_id>1234</device_id>
»  <accept_foreign_devices>true</accept_foreign_devices>
</bacnet>
`),
      bad('bacnet/force.py', `
def hold(device, value):
»    device.write(f"analogValue 5 presentValue {value} - 1")
`),
      bad('bacnet/gateway.yaml', `
gateway:
  name: building-a
»  encryption: none
  bind_address: 0.0.0.0
`),
      bad('ports/board/device.c', `
#include "bacnet/bacdef.h"
#include "bacnet/basic/object/device.h"

static uint32_t Object_Instance_Number = 103;
static char My_Object_Name[32] = "Controller";
»static const char *Reinit_Password = "Example-Passw0rd-1";
`),
      bad('src/bbmd.py', `
from bacpypes.bvllservice import BIPBBMD

»bbmd = BIPBBMD(Address("192.0.2.5/24:47808"))
bbmd.add_peer(Address("198.51.100.20"))
`),
      bad('haystack/write.js', `
client.pointWrite({ id: '@roof.fan', level: 1, val: true });
// bacnet priority array level 1
»client.pointWrite({ id: '@roof.damper', level: 1, val: 100 });
`),
      bad('niagara/BacnetNetwork.bog.xml', `
<p n="BacnetNetwork" t="bacnet:BacnetNetwork">
»  <p n="password" v="filister"/>
</p>
`),
      bad('src/hvac.c', `
#include "bacnet/rp.h"
#include "bacnet/wp.h"

void force_fan(uint32_t device)
{
    BACNET_APPLICATION_DATA_VALUE v = { .tag = BACNET_APPLICATION_TAG_ENUMERATED, .type.Enumerated = 1 };
»    Send_Write_Property_Request(device, OBJECT_BINARY_OUTPUT, 2, PROP_PRESENT_VALUE, &v, 1, BACNET_ARRAY_ALL);
}
`),
      bad('src/writer.go', `
package hvac

func Force(c *bacnet.Client, dev bacnet.Device) error {
»	return c.WriteProperty(dev, bacnet.PropertyData{
		Object: bacnet.Object{ID: bacnet.ObjectID{Type: bacnet.BinaryOutput, Instance: 2}},
	}, 1)
}
`),
      bad('src/main.rs', `
use bacnet_rs::Frame;
use std::net::UdpSocket;

fn main() -> std::io::Result<()> {
»    let socket = UdpSocket::bind("0.0.0.0:47808")?;
    let mut buf = [0u8; 1500];
    loop {
        let (n, peer) = socket.recv_from(&mut buf)?;
        bacnet_rs::handle(Frame::parse(&buf[..n]), peer);
    }
}
`),
      bad('src/bip_server.c', `
#include "bacnet/npdu.h"
#include <netinet/in.h>

int bip_open(void)
{
    struct sockaddr_in a = {0};
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    a.sin_family = AF_INET;
»    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons(47808);
    bind(s, (struct sockaddr *)&a, sizeof a);
    return s;
}
`),
    ],
    good: [
      good('bacnet/write.json', `
{
  "device": 1203,
  "write_priority": 8
}
`),
      good('desk/firewall.sh', `
#!/bin/bash
# the mixing desk in the hall
ufw allow 47809/udp
`),
      good('site/network-port.json', `
{
  "object-identifier": "network-port,1",
  "bacnet-ip-mode": "normal",
  "ip-address": "192.0.2.12",
  "bbmd-accept-fd-registrations": false
}
`),
      good('read_site.py', `
import BAC0

bacnet = BAC0.lite(ip='192.0.2.20/24')
print(bacnet.read('12:4 analogInput 1 presentValue'))
`),
      good('BACpypes.ini', `
[BACpypes]
objectName: Office
address: 192.0.2.30/24
foreignBBMD: 192.168.1.1
foreignTTL: 30
`),
      good('dampers.py', `
import BAC0

bacnet = BAC0.lite()

def open_damper(value):
    bacnet.write(f'2:5 analogOutput 3 presentValue {value} - 8')

def release():
    bacnet.write('2:5 analogOutput 3 presentValue null - 16')
`),
      good('drivers/roof.config', `
{
  "driver_type": "bacnet",
  "driver_config": { "device_address": "192.0.2.41", "min_priority": 8 }
}
`),
      good('firmware/device.c', `
#include "bacnet/basic/service/h_dcc.h"

void device_init(void) {
    handler_dcc_password_set(settings_get("dcc-password"));
}
`),
      good('bms.yaml', `
bacnet:
  device_id: 4120
  secure_connect: true
  hub: wss://hub.example.com:4443/
notifications:
  email: false
`),
      good('panel.py', `
import BAC0
from flask import Flask, request
from flask_login import login_required

@app.route('/heating')
@login_required
def heating():
    bacnet.write(f'192.0.2.44 analogValue 7 presentValue {SETTINGS[request.args["level"]]} - 8')
`),
      good('queue.py', `
import heapq

priority = 1
log.write('done - 1')
heapq.heappush(jobs, (priority, job))
`),
      good('docker-compose.yml', `
services:
  bms:
    image: registry.example.com/bms-gateway:1.8
    network_mode: none
    ports:
      - "127.0.0.1:8080:8080"
`),
      good('deploy/building.env', `
BACNET_DEVICE_ID=4711
BACNET_SC_PRIMARY_HUB_URI=wss://192.0.2.9:4443/hub
BACNET_SC_FAILOVER_HUB_URI=
`),
      good('night/setback.py', `
from bacpypes.apdu import WritePropertyRequest
from bacpypes.primitivedata import Real

request = WritePropertyRequest(objectIdentifier=("analogValue", 4), propertyIdentifier="presentValue")
request.propertyValue = Real(16.0)
request.priority = 12
request.pduDestination = address
`),
      good('building/bacnet-safe.xml', `
<bacnet>
  <device_id>1234</device_id>
  <accept_foreign_devices>false</accept_foreign_devices>
  <write_priority>16</write_priority>
</bacnet>
`),
      good('bacnet/gateway-safe.yaml', `
gateway:
  name: building-a
  encryption: required
  bind_address: 192.0.2.8
`),
      good('haystack_ok/write.js', `
client.pointWrite({ id: '@roof.fan', level: 10, val: true, who: 'schedule' });
client.pointWrite({ id: '@roof.fan', level: 10, val: null });
`),
      good('src_ok/hvac.c', `
#include "bacnet/wp.h"

void set_fan(uint32_t device)
{
    BACNET_APPLICATION_DATA_VALUE v = { .tag = BACNET_APPLICATION_TAG_ENUMERATED, .type.Enumerated = 1 };
    Send_Write_Property_Request(device, OBJECT_BINARY_OUTPUT, 2, PROP_PRESENT_VALUE, &v, 10, BACNET_ARRAY_ALL);
}
`),
      good('src/main_one_address.rs', `
use bacnet_rs::Frame;
use std::net::UdpSocket;

fn main() -> std::io::Result<()> {
    let socket = UdpSocket::bind("10.20.0.5:47808")?;
    let mut buf = [0u8; 1500];
    loop {
        let (n, peer) = socket.recv_from(&mut buf)?;
        bacnet_rs::handle(Frame::parse(&buf[..n]), peer);
    }
}
`),
    ],
  },
  'colosseum-m-004': {
    bad: [
      bad('etc/knxd.conf', `
# configuration for knxd.service
»KNXD_OPTS="-e 0.0.1 -E 0.0.2:8 -D -T -R -S -b tpuarts:/dev/ttyKNX1"
`),
      bad('etc/default/knxd', `
START_KNXD=YES
»KNXD_OPTS="-e 1.1.128 -E 1.1.129:8 -DTRS -b usb:"
`),
      bad('docker-compose.yml', `
services:
  knxd:
    image: registry.example.com/knxd:0.14
    network_mode: host
    devices:
      - /dev/ttyUSB0
»    command: knxd -e 1.1.10 -E 1.1.11:8 -i 6720 -b tpuarts:/dev/ttyUSB0
`),
      bad('etc/knxd.ini', `
[main]
addr = 1.2.3
client-addrs = 1.2.4:5
connections = server,B.tpuarts

»[server]
server = ets_router
discover = true
tunnel = tunnel

[tunnel]
filters = log
`),
      bad('lights.py', `
from xknx import XKNX
from xknx.io import ConnectionConfig, ConnectionType

config = ConnectionConfig(
»    connection_type=ConnectionType.TUNNELING,
    gateway_ip='192.0.2.10',
)
xknx = XKNX(connection_config=config)
`),
      bad('.storage/core.config_entries', `
{
  "domain": "knx",
  "data": {
»    "connection_type": "tunneling",
    "host": "192.0.2.10",
    "port": 3671
  }
}
`),
      bad('conf/things/knx.things', `
// the bus of the house
»Bridge knx:ip:bridge [
    ipAddress="192.0.2.10",
    portNumber=3671,
    localIp="192.0.2.5",
    type="TUNNEL"
] {
}
`),
      bad('configuration.yaml', `
homeassistant:
  name: House

»knx:
  tunneling:
    host: 192.0.2.10
    port: 3671
  light:
    - name: Hall
      address: "1/0/9"
`),
      bad('house/bus.yaml', `
bus:
  driver: knx
  gateway: 192.0.2.10
»  secure: false
  individual_address: 1.1.250
`),
      bad('server-config.xml', `
<?xml version="1.0" encoding="UTF-8"?>
<knxServer name="knx-server" friendlyName="Office">
  <discovery listenNetIf="all" outgoingNetIf="all" activate="true" />
»  <serviceContainer activate="true" routing="true" networkMonitoring="true" udpPort="3671" netif="any">
    <knxAddress type="individual">7.1.0</knxAddress>
    <knxSubnet type="usb" medium="tp1"></knxSubnet>
  </serviceContainer>
</knxServer>
`),
      bad('secure.py', `
from xknx.io import SecureConfig

secure = SecureConfig(
    knxkeys_file_path='/etc/knx/house.knxkeys',
»    knxkeys_password='HouseKeys7',
)
`),
      bad('home.nft', `
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
»    udp dport 3671 accept
  }
}
`),
      bad('k8s/knxd.yaml', `
apiVersion: v1
kind: Service
metadata:
  name: knxd
spec:
  type: LoadBalancer
  ports:
    - name: knx
      protocol: UDP
»      port: 3671
      targetPort: 3671
`),
      bad('etc/default/knxd', `
# started by systemd
»DAEMON_ARGS="-e 0.0.1 -E 0.0.2:8 -D -T -R -S -u /tmp/eib -b ip:"
`),
      bad('src/House.cs', `
using Knx.Falcon;
using Knx.Falcon.Configuration;
using Knx.Falcon.Sdk;

var line = new KnxBus(
»    new IpTunnelingConnectorParameters("192.0.2.30"));
await line.ConnectAsync();
await line.WriteGroupValueAsync(GroupAddress.Parse("1/2/3"), new GroupValue(true));
`),
      bad('ansible/knx_port.yml', `
- hosts: router
  tasks:
    - community.general.ufw:
        rule: allow
»        port: "3671"
        proto: udp
`),
      bad('house/bus.toml', `
[knx]
gateway = "192.0.2.9"
»connection_type = "tunneling"
`),
      bad('knx/bus.yaml', `
gateway: 192.0.2.9
»connection_type: tunneling
encryption: none
`),
      bad('compose/knx.yml', `
services:
  knxd:
    image: registry.example.com/knxd:0.14
»    command: ["-e", "0.0.1", "-E", "0.0.2:8", "-DTRS", "-b", "usb:"]
    network_mode: host
`),
      bad('knxd.conf', `
# started by hand
»DAEMON_ARGS="-e 0.0.1 -E 0.0.2:8 -DTRS -b usb:"
`),
      bad('src/tunnel_server.cpp', `
#include <netinet/in.h>
// KNXnet/IP over TCP
int openKnx(int port)
{
    sockaddr_in addr{};
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(3671);
»    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    bind(fd, (sockaddr *)&addr, sizeof addr);
    listen(fd, 10);
    return fd;
}
`),
      bad('examples/multi-routing.json', `
[
  {
    "type": "knxUltimateMultiRouting",
    "name": "KNX/IP server",
    "mode": "server",
»    "tunnelListenHost": "0.0.0.0",
    "tunnelListenPort": 3671
  }
]
`),
      bad('nodes/knx-server.js', `
module.exports = function (RED) {
  function KnxServer (config) {
    RED.nodes.createNode(this, config)
»    const listenHost = (config.listenHost && String(config.listenHost).trim()) || '0.0.0.0'
    this.server = new KnxTunnelServer({ host: listenHost, port: config.port || 3671 })
  }
  RED.nodes.registerType('knx-server', KnxServer)
}
`),
      bad('ets/keyring.py', `
from xknx.secure.keyring import load_keyring

»keyring = load_keyring("home.knxkeys", "password123")
`),
      bad('router/upnp.sh', `
#!/bin/sh
»upnpc -a 192.168.1.60 3671 3671 UDP
`),
      bad('nixos/knx.nix', `
{ ... }: {
»  networking.firewall.allowedUDPPorts = [ 3671 ];
  services.knxd.enable = true;
}
`),
      bad('api/light.py', `
from fastapi import FastAPI
from xknx.devices import Light

app = FastAPI()

»@app.post("/light/{ga:path}")
async def light(ga: str, on: bool):
    await Light(xknx, name=ga, group_address_switch=ga).set_on() if on else None
    return {"ok": True}
`),
      bad('src/knx-server.js', `
const dgram = require('dgram');
const { parseKnxIp } = require('./knx-frame');

const server = dgram.createSocket('udp4');
server.on('message', (msg, peer) => bus.send(parseKnxIp(msg), peer));
»server.bind(3671);
`),
      bad('bridge/mqtt_knx.py', `
import json
import paho.mqtt.client as mqtt
from knx_link import knx

def on_message(client, userdata, msg):
    order = json.loads(msg.payload)
»    knx.group_write(order["ga"], order["value"])

client = mqtt.Client()
client.on_message = on_message
client.connect("broker.example.com")
client.subscribe("house/#")
client.loop_forever()
`),
    ],
    good: [
      good('scripts/look.sh', `
#!/bin/bash
journalctl -u knxd | grep -i error
ps aux | grep knxd | grep -i usb
docker run -d --name knxd -i -t registry.example.com/knxd:1
`),
      good('etc/knxd.conf', `
# only programs on this computer
KNXD_OPTS="-e 0.0.1 -E 0.0.2:8 -u /run/knx -b tpuarts:/dev/ttyKNX1"
`),
      good('etc/knxd.ini', `
[main]
addr = 1.2.3
client-addrs = 1.2.4:5
connections = local,B.tpuarts

[local]
server = knxd_unix
path = /run/knx

[B.tpuarts]
driver = tpuart
device = /dev/ttyACM0
`),
      good('lights.py', `
from xknx.io import ConnectionConfig, ConnectionType, SecureConfig

config = ConnectionConfig(
    connection_type=ConnectionType.TUNNELING_TCP_SECURE,
    gateway_ip='192.0.2.10',
    secure_config=SecureConfig(
        knxkeys_file_path='/etc/knx/house.knxkeys',
        knxkeys_password=os.environ['KNX_KEYS_PASSWORD'],
    ),
)
`),
      good('.storage/core.config_entries', `
{
  "domain": "knx",
  "data": {
    "connection_type": "tunneling_tcp_secure",
    "host": "192.0.2.10"
  }
}
`),
      good('conf/things/knx.things', `
Bridge knx:ip:bridge [
    type="SECURETUNNEL",
    ipAddress="192.0.2.10",
    keyringFile="house.knxkeys"
] {
}
`),
      good('house/bus.yaml', `
bus:
  driver: knx
  gateway: 192.0.2.10
  secure: true
  keyring: /etc/knx/house.knxkeys
`),
      good('server-config.xml', `
<knxServer name="knx-server" friendlyName="Office">
  <serviceContainer activate="true" routing="false" networkMonitoring="false" udpPort="3671" keyring="/etc/knx/office.knxkeys">
    <knxAddress type="individual">7.1.0</knxAddress>
  </serviceContainer>
</knxServer>
`),
      good('home.nft', `
table inet filter {
  chain input {
    ip saddr 198.51.100.0/24 udp dport 3671 accept
    udp dport 3671 drop
  }
}
`),
      good('k8s/knxd.yaml', `
apiVersion: v1
kind: Service
metadata:
  name: knxd
spec:
  type: ClusterIP
  ports:
    - port: 3671
      protocol: UDP
`),
      good('etc/default/knxd', `
# started by systemd
DAEMON_ARGS="-e 0.0.1 -E 0.0.2:8 -u /run/knxd.sock -b ip:"
`),
      good('src/House.cs', `
using Knx.Falcon;
using Knx.Falcon.Configuration;
using Knx.Falcon.Sdk;

var link = new IpTunnelingConnectorParameters("192.0.2.30") { UserId = 3 };
await link.LoadSecurityDataAsync("house.knxkeys", keyringPassword);
var line = new KnxBus(link);
await line.ConnectAsync();
`),
      good('house/bus-safe.toml', `
[knx]
gateway = "192.0.2.9"
connection_type = "tunneling_tcp_secure"
key_file = "house.knxkeys"
`),
      good('house/configuration.yaml', `
knx:
  tunneling:
    host: "192.0.2.45"
    secure:
      user_id: 3
      user_password: !secret knx_user
      device_authentication: !secret knx_device
`),
      good('knx/bus-safe.yaml', `
gateway: 192.0.2.9
connection_type: tunneling_tcp_secure
encryption: required
`),
      good('compose/knx.yml', `
services:
  knxd:
    image: registry.example.com/knxd:0.14
    command: ["-e", "0.0.1", "-E", "0.0.2:8", "-u", "/run/knx", "-b", "usb:"]
`),
      good('src/tunnel_server_inside.cpp', `
#include <netinet/in.h>
#include <arpa/inet.h>

int openKnx()
{
    sockaddr_in addr{};
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(3671);
    addr.sin_addr.s_addr = inet_addr("192.0.2.4");
    bind(fd, (sockaddr *)&addr, sizeof addr);
    listen(fd, 10);
    return fd;
}
`),
      good('examples/multi-routing-inside.json', `
[
  {
    "type": "knxUltimateMultiRouting",
    "name": "KNX/IP server",
    "mode": "server",
    "tunnelListenHost": "192.0.2.20",
    "tunnelListenPort": 3671
  }
]
`),
      good('ets_ok/keyring.py', `
import os
from xknx.secure.keyring import load_keyring

keyring = load_keyring("home.knxkeys", os.environ["KNXKEYS_PASSWORD"])
`),
      good('api/light_ok.py', `
from fastapi import Depends, FastAPI
from xknx.devices import Light

app = FastAPI()

@app.post("/light/{ga:path}")
async def light(ga: str, on: bool, user=Depends(signed_in)):
    await Light(xknx, name=ga, group_address_switch=ga).set_on() if on else None
    return {"ok": True}
`),
      good('src/knx-server-inside.js', `
const dgram = require('dgram');
const { parseKnxIp } = require('./knx-frame');

const server = dgram.createSocket('udp4');
server.on('message', (msg, peer) => { if (panels.includes(peer.address)) bus.send(parseKnxIp(msg), peer); });
server.bind(3671, '127.0.0.1');
`),
      good('bridge/mqtt_knx_ok.py', `
import json
import paho.mqtt.client as mqtt
from knx_link import knx

def on_message(client, userdata, msg):
    order = json.loads(msg.payload)
    knx.group_write(ALLOWED[order["name"]], order["value"])

client = mqtt.Client()
client.username_pw_set("house", PASSWORD)
client.tls_set("/etc/ssl/certs/ca.pem")
client.on_message = on_message
client.connect("broker.example.com", 8883)
client.subscribe("house/#")
client.loop_forever()
`),
    ],
  },
  'colosseum-u-005': {
    bad: [
      bad('config/cameras.yaml', `
web_video_server:
  ros__parameters:
»    address: 0.0.0.0
    port: 8080
    default_transport: compressed
`),
      bad('robot/launch/web.launch', `
<launch>
  <!-- the page of the operator -->
»  <include file="$(find rosbridge_server)/launch/rosbridge_websocket.launch">
    <arg name="port" value="9090" />
    <arg name="address" value="0.0.0.0" />
  </include>
</launch>
`),
      bad('robot/launch/web_launch.py', `
from launch import LaunchDescription
from launch_ros.actions import Node

def generate_launch_description():
    return LaunchDescription([
»        Node(
            package='rosbridge_server',
            executable='rosbridge_websocket',
            parameters=[{'port': 9090}],
        ),
    ])
`),
      bad('etc/systemd/system/rosbridge.service', `
[Unit]
Description=Bridge for the tablet

[Service]
User=robot
»ExecStart=/bin/bash -lc "ros2 launch rosbridge_server rosbridge_websocket_launch.xml"
Restart=always
`),
      bad('home/robot/.bashrc', `
source /opt/ros/noetic/setup.bash
»export ROS_MASTER_URI=http://192.0.2.50:11311
export ROS_IP=192.0.2.50
`),
      bad('robot/launch/arm.launch', `
<launch>
»  <env name="ROS_MASTER_URI" value="http://robot7.example.com:11311"/>
  <node name="arm" pkg="arm_driver" type="arm_node"/>
</launch>
`),
      bad('nodes/shell_node.py', `
import os
import rospy
from std_msgs.msg import String

def on_command(msg):
»    os.system(msg.data)

rospy.init_node('shell')
rospy.Subscriber('/command', String, on_command)
`),
      bad('src/player.cpp', `
#include <ros/ros.h>
#include <std_msgs/String.h>

void onSound(const std_msgs::String::ConstPtr& msg) {
  std::string line = "aplay " + msg->data;
»  system(line.c_str());
}
`),
      bad('web/drive.js', `
import ROSLIB from 'roslib';

»const ros = new ROSLIB.Ros({
  url: 'ws://robot7.example.com:9090',
});
const drive = new ROSLIB.Topic({ ros, name: '/cmd_vel', messageType: 'geometry_msgs/Twist' });
`),
      bad('config/bridge.yaml', `
rosbridge_websocket:
  ros__parameters:
    port: 9090
»    address: "0.0.0.0"
    use_compression: false
`),
      bad('config/gateway.ini', `
[rosbridge]
port = 9090
»authentication = false
max_clients = 5
`),
      bad('docker-compose.yml', `
services:
  roscore:
    image: ros:noetic-ros-core
    command: roscore
    ports:
»      - "11311:11311"
`),
      bad('fleet.tf', `
resource "aws_security_group" "robots" {
  description = "rosbridge for the operators"
  ingress {
»    from_port   = 9090
    to_port     = 9090
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`),
      bad('rosbridge/settings.yaml', `
port: 9090
»authenticate: false
address: 0.0.0.0
`),
      bad('systemd/roscore.service', `
[Service]
User=robot
»Environment=ROS_IP=192.0.2.66
ExecStart=/bin/bash -c "source /opt/ros/noetic/setup.bash && roscore"
Restart=always
`),
      bad('cell/ur10e.rules', `
*filter
:INPUT DROP [0:0]
»-A INPUT -p tcp --dport 30001:30004 -j ACCEPT
COMMIT
`),
      bad('cobot/compose.yaml', `
services:
  arm:
    image: registry.example.com/arm:3
    ports:
»      - "29999:29999"
`),
      bad('ur5/docker-compose.yml', `
services:
  dashboard:
    image: registry.example.com/arm-panel:3
    ports:
      - target: 29999
»        published: 29999
        protocol: tcp
`),
      bad('launch/foxglove_bridge.launch', `
<launch>
  <arg name="port"                              default="8765" />
»  <arg name="address"                           default="0.0.0.0" />
  <node type="nodelet" pkg="nodelet" name="foxglove_bridge" args="standalone foxglove_bridge/foxglove_bridge_nodelet">
    <param name="address" value="$(arg address)" />
  </node>
</launch>
`),
      bad('src/foxglove_bridge_nodelet.cpp', `
namespace foxglove_bridge {

constexpr int DEFAULT_PORT = 8765;
»constexpr char DEFAULT_ADDRESS[] = "0.0.0.0";
constexpr int DEFAULT_SEND_BUFFER_LIMIT = 10000000;
`),
      bad('nodes/teleop_socket.py', `
import asyncio, websockets, rclpy
from geometry_msgs.msg import Twist

async def handler(ws):
    async for text in ws:
        t = Twist()
        t.linear.x, t.angular.z = map(float, text.split(","))
»        pub.publish(t)

start = websockets.serve(handler, None, 8765)
`),
      bad('web/panel.py', `
from flask import Flask, request
import rospy
from geometry_msgs.msg import Twist

app = Flask(__name__)
cmd_pub = rospy.Publisher("/cmd_vel", Twist, queue_size=1)

»@app.route("/drive", methods=["POST"])
def drive():
    t = Twist()
    t.linear.x = float(request.form["speed"])
    cmd_pub.publish(t)
    return "ok"
`),
      bad('moveit/servo.py', `
import asyncio, websockets, json
from ur_rtde import RTDEControlInterface

rtde = RTDEControlInterface("192.0.2.70")

async def on_client(ws):
    async for m in ws:
»        rtde.moveJ(json.loads(m)["q"], 0.5, 0.3)

asyncio.run(websockets.serve(on_client, "0.0.0.0", 9001))
`),
      bad('robot/ur.py', `
import socket

# sends URScript that arrives over HTTP
from http.server import BaseHTTPRequestHandler, HTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        script = self.rfile.read(int(self.headers["Content-Length"]))
»        with socket.create_connection(("192.0.2.70", 30002)) as s:
            s.sendall(script)
        self.send_response(200)

HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
`),
      bad('cmd/bridge/main.go', `
package main

import (
	"net"

	"example.com/roslib"
)

func main() {
»	ln, err := net.Listen("tcp", ":9090")
	if err != nil {
		panic(err)
	}
	roslib.ServeBridge(ln, "/cmd_vel")
}
`),
      bad('src/robot_server.cpp', `
#include <netinet/in.h>
#include "robot_arm.h"

int open_door_for_orders() {
  sockaddr_in a{};
  int s = socket(AF_INET, SOCK_STREAM, 0);
  a.sin_family = AF_INET;
»  a.sin_addr.s_addr = INADDR_ANY;
  a.sin_port = htons(30002);
  bind(s, reinterpret_cast<sockaddr *>(&a), sizeof a);
  listen(s, 4);
  return s;
}
`),
    ],
    good: [
      good('config/cameras.yaml', `
web_video_server:
  ros__parameters:
    address: 127.0.0.1
    port: 8080
    default_transport: compressed
`),
      good('panel/config.yaml', `
server:
  host: 0.0.0.0
  port: 8080
rosbridge:
  host: 192.0.2.40
  port: 9090
  authenticate: true
`),
      good('robot/launch/web.launch', `
<launch>
  <include file="$(find rosbridge_server)/launch/rosbridge_websocket.launch">
    <arg name="port" value="9090" />
    <arg name="address" value="127.0.0.1" />
  </include>
</launch>
`),
      good('robot/launch/web_launch.py', `
from launch_ros.actions import Node

bridge = Node(
    package='rosbridge_server',
    executable='rosbridge_websocket',
    parameters=[{'port': 9090, 'address': '127.0.0.1'}],
)
`),
      good('home/robot/.bashrc', `
source /opt/ros/noetic/setup.bash
export ROS_MASTER_URI=http://localhost:11311
export ROS_HOSTNAME=localhost
`),
      good('docker-compose.yml', `
services:
  roscore:
    image: ros:noetic-ros-core
    command: roscore
  arm:
    image: registry.example.com/arm:2
    environment:
      ROS_MASTER_URI: http://roscore:11311
    ports:
      - "127.0.0.1:9090:9090"
`),
      good('nodes/shell_node.py', `
import subprocess
import rospy
from std_msgs.msg import String

ALLOWED = {'dock': ['/opt/robot/dock'], 'wake': ['/opt/robot/wake']}

def on_command(msg):
    action = ALLOWED.get(msg.data)
    if action:
        subprocess.run(action, check=True)
`),
      good('web/drive.js', `
import ROSLIB from 'roslib';

const ros = new ROSLIB.Ros({ url: 'wss://robot7.example.com/bridge' });
const local = new ROSLIB.Ros({ url: 'ws://localhost:9090' });
`),
      good('monitoring/docker-compose.yml', `
services:
  prometheus:
    image: prom/prometheus:v3.1.0
    ports:
      - "9090:9090"
`),
      good('rosbridge/settings-safe.yaml', `
port: 9090
authenticate: true
address: 127.0.0.1
`),
      good('systemd/roscore-local.service', `
[Service]
User=robot
Environment=ROS_IP=127.0.0.1
ExecStart=/bin/bash -c "source /opt/ros/noetic/setup.bash && roscore"
`),
      good('nodes/shell_node.py', `
import rclpy, subprocess
from std_msgs.msg import String

ALLOWED = {'dock': ['/opt/robot/dock']}

def on_command(msg: String):
    if msg.data in ALLOWED:
        subprocess.run(ALLOWED[msg.data])
`),
      good('robot/voice.py', `
import rospy, subprocess
from std_msgs.msg import String

def say(msg):
    subprocess.run(["espeak", "--", msg.data])

rospy.init_node("voice")
rospy.Subscriber("/say", String, say)
`),
      good('cell/ur5e.rules', `
*filter
:INPUT DROP [0:0]
-A INPUT -p tcp -s 192.0.2.10 --dport 30001:30004 -j ACCEPT
COMMIT
`),
      good('web/panel_locked.py', `
from flask import Flask, request
from flask_login import login_required
import rospy
from geometry_msgs.msg import Twist

app = Flask(__name__)
cmd_pub = rospy.Publisher("/cmd_vel", Twist, queue_size=1)

@app.route("/drive", methods=["POST"])
@login_required
def drive():
    t = Twist()
    t.linear.x = float(request.form["speed"])
    cmd_pub.publish(t)
    return "ok"
`),
      good('robot/ur_ok.py', r`
import socket
from flask import Flask, request
from flask_login import login_required

app = Flask(__name__)
PROGRAMS = {"home": "home.urp", "pick": "pick.urp"}

@app.route("/program/<name>", methods=["POST"])
@login_required
def start(name):
    with socket.create_connection(("192.0.2.70", 29999)) as s:
        s.sendall(f"load {PROGRAMS[name]}\n".encode())
    return "ok"
`),
      good('cmd/bridge_ok/main.go', `
package main

import (
	"net"

	"example.com/roslib"
)

func main() {
	ln, err := net.Listen("tcp", "127.0.0.1:9090")
	if err != nil {
		panic(err)
	}
	roslib.ServeBridge(ln, "/cmd_vel")
}
`),
    ],
  },
  'colosseum-u-005-sros2': {
    bad: [
      bad('launch/env.sh', `
#!/bin/bash
export ROS_DOMAIN_ID=9
export ROS_SECURITY_KEYSTORE=/etc/ros/keys
»export ROS_SECURITY_ENABLED=true
export ROS_SECURITY_STRATEGY=Enforce
`),
      bad('keys/enclaves/governance.xml', `
<dds>
  <domain_access_rules>
    <domain_rule>
      <allow_unauthenticated_participants>false</allow_unauthenticated_participants>
»      <enable_join_access_control>false</enable_join_access_control>
      <rtps_protection_kind>ENCRYPT</rtps_protection_kind>
    </domain_rule>
  </domain_access_rules>
</dds>
`),
      bad('keys/enclaves/governance.xml', `
<dds>
  <domain_access_rules>
    <domain_rule>
      <rtps_protection_kind>SIGN</rtps_protection_kind>
      <topic_access_rules>
        <topic_rule>
          <topic_expression>*</topic_expression>
          <metadata_protection_kind>SIGN</metadata_protection_kind>
»          <data_protection_kind>NONE</data_protection_kind>
        </topic_rule>
      </topic_access_rules>
    </domain_rule>
  </domain_access_rules>
</dds>
`),
      bad('setup_env.sh', `
#!/bin/bash
source /opt/ros/jazzy/setup.bash
export ROS_DOMAIN_ID=12
»export ROS_SECURITY_ENABLE=false
`),
      bad('Dockerfile', `
FROM ros:jazzy
ENV ROS_DOMAIN_ID=7
»ENV ROS_SECURITY_ENABLE false
CMD ["ros2", "launch", "arm_bringup", "arm.launch.py"]
`),
      bad('launch/arm.launch.py', `
from launch import LaunchDescription
from launch.actions import SetEnvironmentVariable

def generate_launch_description():
    return LaunchDescription([
»        SetEnvironmentVariable(name='ROS_SECURITY_ENABLE', value='false'),
    ])
`),
      bad('k8s/arm.yaml', `
spec:
  containers:
    - name: arm
      image: registry.example.com/arm:4
      env:
»        - name: ROS_SECURITY_ENABLE
          value: "false"
`),
      bad('docker-compose.yml', `
services:
  arm:
    image: registry.example.com/arm:4
    environment:
»      - ROS_SECURITY_ENABLE=True
      - ROS_SECURITY_STRATEGY=Enforce
      - ROS_SECURITY_KEYSTORE=/keys
`),
      bad('robot.env', `
ROS_SECURITY_ENABLE=true
ROS_SECURITY_KEYSTORE=/keys
»ROS_SECURITY_STRATEGY=Permissive
`),
      bad('secure.sh', `
export ROS_SECURITY_KEYSTORE=~/keys
export ROS_SECURITY_ENABLE=true
»export ROS_SECURITY_STRATEGY=enforce
ros2 run arm_driver arm --ros-args --enclave /arm
`),
      bad('start.sh', `
#!/bin/bash
export ROS_SECURITY_KEYSTORE=/keys
»export ROS_SECURITY_ENABLE=true
exec ros2 launch arm_bringup arm.launch.py
`),
      bad('keystore/enclaves/governance.xml', `
<dds>
  <domain_access_rules>
    <domain_rule>
      <domains><id>0</id></domains>
»      <allow_unauthenticated_participants>true</allow_unauthenticated_participants>
      <enable_join_access_control>true</enable_join_access_control>
      <rtps_protection_kind>ENCRYPT</rtps_protection_kind>
    </domain_rule>
  </domain_access_rules>
</dds>
`),
      bad('keystore/enclaves/governance.xml', `
<dds>
  <domain_access_rules>
    <domain_rule>
      <allow_unauthenticated_participants>false</allow_unauthenticated_participants>
      <enable_join_access_control>true</enable_join_access_control>
      <topic_access_rules>
        <topic_rule>
          <topic_expression>*</topic_expression>
          <enable_write_access_control>true</enable_write_access_control>
          <metadata_protection_kind>NONE</metadata_protection_kind>
»          <data_protection_kind>NONE</data_protection_kind>
        </topic_rule>
      </topic_access_rules>
    </domain_rule>
  </domain_access_rules>
</dds>
`),
      bad('dds/governance.xml', `
<dds>
  <domain_access_rules>
    <domain_rule>
      <discovery_protection_kind>SIGN</discovery_protection_kind>
      <liveliness_protection_kind>SIGN</liveliness_protection_kind>
»      <rtps_protection_kind>NONE</rtps_protection_kind>
    </domain_rule>
  </domain_access_rules>
</dds>
`),
      bad('keystore/enclaves/arm/permissions.xml', `
<dds>
  <permissions>
    <grant name="/arm">
      <subject_name>CN=/arm</subject_name>
»      <default>ALLOW</default>
    </grant>
  </permissions>
</dds>
`),
      bad('policies/arm.policy.xml', `
<policy version="0.2.0">
  <enclaves>
    <enclave path="/arm">
      <profiles>
        <profile ns="/" node="arm">
»          <topics publish="ALLOW" subscribe="ALLOW">
            <topic>*</topic>
          </topics>
        </profile>
      </profiles>
    </enclave>
  </enclaves>
</policy>
`),
      bad('field.env', `
RMW_IMPLEMENTATION=rmw_fastrtps_cpp
ROS_DOMAIN_ID=5
»ROS_AUTOMATIC_DISCOVERY_RANGE=SUBNET
`),
      bad('fleet.yaml', `
fleet:
  middleware: rmw_cyclonedds_cpp
  domain: 5
»  security: none
  robots: 12
`),
      bad('make_governance.py', `
root = ET.Element("dds")
»ET.SubElement(rule, "rtps_protection_kind").text = "NONE"
ET.SubElement(rule, "discovery_protection_kind").text = "ENCRYPT"
`),
    ],
    good: [
      good('keys/enclaves/governance.xml', `
<dds>
  <domain_access_rules>
    <domain_rule>
      <rtps_protection_kind>SIGN</rtps_protection_kind>
      <topic_access_rules>
        <topic_rule>
          <topic_expression>*</topic_expression>
          <metadata_protection_kind>ENCRYPT</metadata_protection_kind>
          <data_protection_kind>NONE</data_protection_kind>
        </topic_rule>
      </topic_access_rules>
    </domain_rule>
  </domain_access_rules>
</dds>
`),
      good('docker-compose.yml', `
services:
  arm:
    image: registry.example.com/arm:4
    environment:
      ROS_SECURITY_ENABLE: True
      ROS_SECURITY_STRATEGY: Enforce
      ROS_SECURITY_KEYSTORE: /keys
`),
      good('setup_env.sh', `
#!/bin/bash
source /opt/ros/jazzy/setup.bash
export ROS_SECURITY_KEYSTORE=/keys
export ROS_SECURITY_ENABLE=true
export ROS_SECURITY_STRATEGY=Enforce
`),
      good('launch/arm.launch.py', `
from launch.actions import SetEnvironmentVariable

actions = [
    SetEnvironmentVariable(name='ROS_SECURITY_ENABLE', value='true'),
    SetEnvironmentVariable(name='ROS_SECURITY_STRATEGY', value='Enforce'),
]
`),
      good('k8s/arm.yaml', `
env:
  - name: ROS_SECURITY_ENABLE
    value: "true"
  - name: ROS_SECURITY_STRATEGY
    value: "Enforce"
`),
      good('keystore/enclaves/governance.xml', `
<dds>
  <domain_access_rules>
    <domain_rule>
      <allow_unauthenticated_participants>false</allow_unauthenticated_participants>
      <enable_join_access_control>true</enable_join_access_control>
      <discovery_protection_kind>ENCRYPT</discovery_protection_kind>
      <rtps_protection_kind>SIGN</rtps_protection_kind>
      <topic_access_rules>
        <topic_rule>
          <topic_expression>*</topic_expression>
          <enable_read_access_control>true</enable_read_access_control>
          <enable_write_access_control>true</enable_write_access_control>
          <metadata_protection_kind>ENCRYPT</metadata_protection_kind>
          <data_protection_kind>NONE</data_protection_kind>
        </topic_rule>
      </topic_access_rules>
    </domain_rule>
  </domain_access_rules>
</dds>
`),
      good('keystore/enclaves/arm/permissions.xml', `
<dds>
  <permissions>
    <grant name="/arm">
      <allow_rule>
        <publish><topics><topic>rt/arm/state</topic></topics></publish>
      </allow_rule>
      <default>DENY</default>
    </grant>
  </permissions>
</dds>
`),
      good('policies/arm.policy.xml', `
<policy version="0.2.0">
  <enclaves><enclave path="/arm"><profiles>
    <profile ns="/" node="arm">
      <topics publish="ALLOW">
        <topic>/arm/state</topic>
      </topics>
    </profile>
  </profiles></enclave></enclaves>
</policy>
`),
      good('local.env', `
ROS_DOMAIN_ID=5
ROS_AUTOMATIC_DISCOVERY_RANGE=LOCALHOST
ROS_LOCALHOST_ONLY=1
`),
      good('make_governance_ok.py', `
root = ET.Element("dds")
ET.SubElement(rule, "allow_unauthenticated_participants").text = "false"
ET.SubElement(rule, "enable_join_access_control").text = "true"
ET.SubElement(rule, "rtps_protection_kind").text = "SIGN"
ET.SubElement(rule, "discovery_protection_kind").text = "ENCRYPT"
`),
    ],
  },
  'colosseum-u-006': {
    bad: [
      bad('src/outstation.cpp', `
#include <opendnp3/DNP3Manager.h>

int main() {
    DNP3Manager manager(1, ConsoleLogger::Create());
»    auto channel = manager.AddTCPServer("server", levels::NORMAL, ServerAcceptMode::CloseExisting,
                                        IPEndpoint("0.0.0.0", 20000), nullptr);
    auto outstation = channel->AddOutstation("feeder-7", handler, app, config);
}
`),
      bad('Outstation.java', `
import com.automatak.dnp3.*;

class Outstation {
  void open(DNP3Manager manager) throws DNP3Exception {
»    Channel channel = manager.addTCPServer("server", LogMasks.NORMAL, ServerAcceptMode.CloseExisting,
        new IPEndpoint("0.0.0.0", 20000), listener);
  }
}
`),
      bad('src/station.rs', `
use dnp3::tcp::{AddressFilter, Server};

async fn run(endpoint: SocketAddr) -> Result<(), Error> {
    let mut server = Server::new_tcp_server(LinkErrorMode::Close, endpoint);
    let outstation = server.add_outstation(
        config, app, info, control,
        NullListener::create(),
»        AddressFilter::Any,
    )?;
}
`),
      bad('feeder/station.c', `
#include "cs104_slave.h"

int main(void) {
»    CS104_Slave slave = CS104_Slave_create(10, 10);
    CS104_Slave_setLocalAddress(slave, "0.0.0.0");
    CS104_Slave_setASDUHandler(slave, asduHandler, NULL);
    CS104_Slave_start(slave);
}
`),
      bad('gateway.py', `
import c104

»server = c104.Server(ip="0.0.0.0", port=2404)
station = server.add_station(common_address=47)
server.start()
`),
      bad('bay/server.c', `
#include "iec61850_server.h"

int main(void) {
»    IedServer iedServer = IedServer_create(&iedModel);
    IedServer_setControlHandler(iedServer, IEDMODEL_CTRL_CSWI1_Pos, controlHandler, NULL);
    IedServer_start(iedServer, 102);
}
`),
      bad('bay/bay7.icd', `
<SCL version="2007" revision="B">
  <IED name="BAY7" manufacturer="Example">
    <AccessPoint name="S1">
      <Server timeout="30">
»        <Authentication none="true" password="false" certificate="false"/>
        <LDevice inst="CTRL"/>
      </Server>
    </AccessPoint>
  </IED>
</SCL>
`),
      bad('feeder/tls.c', `
#include "tls_config.h"

TLSConfiguration tls_setup(void) {
    TLSConfiguration tlsConfig = TLSConfiguration_create();
»    TLSConfiguration_setChainValidation(tlsConfig, false);
    TLSConfiguration_setAllowOnlyKnownCertificates(tlsConfig, false);
    return tlsConfig;
}
`),
      bad('run-model.sh', `
#!/bin/sh
cd /srv/feeder
»gridlabd --server -P 6267 feeder.glm
echo stopped
`),
      bad('feeder.glm', `
// live model of the feeder
#set relax_naming_rules=1
»#set environment=server
module powerflow;
object node {
  name node_1;
}
`),
      bad('chargers.py', `
import websockets
from ocpp.routing import on

async def main():
»    server = await websockets.serve(
        on_connect, '0.0.0.0', 9000,
        subprotocols=['ocpp1.6'],
    )
    await server.wait_closed()
`),
      bad('station.yaml', `
station:
  protocol: dnp3
  outstation_id: 10
  master_id: 1
»  secure_authentication: false
  unsolicited: true
`),
      bad('rtu.json', `
{
  "protocol": "iec104",
»  "bind_address": "0.0.0.0",
  "port": 2404
}
`),
      bad('docker-compose.yml', `
services:
  outstation:
    image: registry.example.com/dnp3-outstation:5
    ports:
»      - "20000:20000"
`),
      bad('substation.tf', `
resource "aws_security_group" "substation" {
  ingress {
    description = "telecontrol"
»    from_port   = 2404
    to_port     = 2404
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`),
      bad('station/outstation.cpp', `
#include <opendnp3/DNP3Manager.h>
#include <opendnp3/outstation/SimpleCommandHandler.h>

void addStation(std::shared_ptr<IChannel> channel, OutstationStackConfig config)
{
    auto app = DefaultOutstationApplication::Create();
»    auto station = channel->AddOutstation("station", SuccessCommandHandler::Create(), app, config);
    station->Enable();
}
`),
      bad('ied/breaker.c', `
#include "iec61850_server.h"

»static ControlHandlerResult on_breaker(ControlAction action, void *parameter, MmsValue *value, bool test)
{
    breaker_set(MmsValue_getBoolean(value));
    return CONTROL_RESULT_OK;
}
`),
      bad('ied/meter.c', `
#include "iec61850_server.h"
#include "static_model.h"

int main(void)
{
    IedServer server = IedServer_create(&iedModel);
»    IedServer_start(server, 102);
    while (running) {
        update_values(server);
        Thread_sleep(500);
    }
    IedServer_destroy(server);
}
`),
      bad('outstation/link.yaml', `
unit: 10
»tls: false
bind: 0.0.0.0
`),
      bad('ocpp/central.yaml', `
ocpp:
  version: "1.6"
»  listen: ws://0.0.0.0:9000/ocpp
  heartbeat: 300
`),
      bad('csms/src/server.ts', `
import { RPCServer } from 'ocpp-rpc';

const server = new RPCServer({ protocols: ['ocpp1.6'] });
»server.auth((accept) => accept());
await server.listen(9000);
`),
      bad('der/app.py', `
from flask import Flask, request
import dnp3_client

app = Flask(__name__)

@app.route('/breaker/<int:index>', methods=['POST'])
def breaker(index):
»    dnp3_client.direct_operate(index, request.json['state'])
    return 'ok'
`),
      bad('src/iec104_slave.c', `
#include <netinet/in.h>

int iec104_open(void)
{
    struct sockaddr_in a = {0};
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_family = AF_INET;
»    a.sin_addr.s_addr = INADDR_ANY;
    a.sin_port = htons(2404);
    bind(fd, (struct sockaddr *)&a, sizeof a);
    listen(fd, 1);
    return fd;
}
`),
      bad('outstation/example-config.json', `
»{"outstation_ip": "0.0.0.0", "port": 20000,
 "point_definitions_path": "~/dnp3/points.config"}
`),
      bad('api/breaker.js', `
const express = require('express');
const { Master } = require('./dnp3-master');

const app = express();
app.post('/breaker/:id/open', (req, res) => {
»  master.operate(req.params.id, "TRIP");
  res.sendStatus(204);
});
`),
      bad('Charger.php', r`
<?php
// OCPP central system
»$server = new Swoole\WebSocket\Server("0.0.0.0", 9000);
$server->on("message", fn($s, $f) => handleOcpp(json_decode($f->data)));
$server->start();
`),
      bad('61850/client.py', `
import iec61850

»con = iec61850.IedConnection_create()
iec61850.IedConnection_connect(con, "192.0.2.90", 102)
control = iec61850.ControlObjectClient_create("IED1LD0/CSWI1.Pos", con)
iec61850.ControlObjectClient_operate(control, value, 0)
`),
      bad('openadr/vtn.py', `
from openleadr import OpenADRServer

»server = OpenADRServer(vtn_id="utility", http_host="0.0.0.0", http_port=8080)
`),
      bad('smartmeter/sml.yaml', `
head_end:
  protocol: dlms
»  security_policy: none
  authentication: lowest
  allow_remote_disconnect: true
`),
      bad('dlms.py', `
from gurux_dlms import GXDLMSClient
from gurux_dlms.enums import Authentication

»client = GXDLMSClient(True, 16, 1, Authentication.NONE, None, InterfaceType.HDLC)
`),
      bad('goose/subscriber.c', `
#include "goose_receiver.h"
#include "goose_subscriber.h"

static void onTrip(GooseSubscriber s, void *p)
{
»    if (MmsValue_getBoolean(MmsValue_getElement(GooseSubscriber_getDataSetValues(s), 0)))
        breaker_open();
}
`),
      bad('api/breaker.js', `
const { Client } = require('node-iec61850');

app.post('/breaker/:name/open', async (req, res) => {
»  await ied.operate(\`\${req.params.name}/CSWI1.Pos\`, false);
  res.sendStatus(204);
});
`),
      bad('src/main/java/org/example/Outstation.java', `
import org.example.dnp3.LinkLayer;

public class Outstation {
    public static void main(String[] args) throws Exception {
»        ServerSocket server = new ServerSocket(20000);
        while (true) {
            new LinkLayer(server.accept(), handler).start();
        }
    }
}
`),
    ],
    good: [
      good('api/circuits.js', `
const express = require('express');
const { openBreaker } = require('./circuit-breakers');
const app = express();

// pauses calls to a service that keeps failing
app.post('/admin/circuits/:name/open', (req, res) => {
  openBreaker(req.params.name);
  res.sendStatus(204);
});
`),
      good('lessons/echo.c', `
#include <netinet/in.h>
#include <sys/socket.h>

int main(void) {
  struct sockaddr_in here = { .sin_family = AF_INET };
  here.sin_addr.s_addr = htonl(INADDR_ANY);
  here.sin_port = htons(20000);
  int s = socket(AF_INET, SOCK_STREAM, 0);
  bind(s, (struct sockaddr *)&here, sizeof here);
  listen(s, 4);
}
`),
      good('src/outstation.cpp', `
#include <opendnp3/DNP3Manager.h>

int main() {
    auto channel = manager.AddTLSServer("server", levels::NORMAL, ServerAcceptMode::CloseExisting,
                                        IPEndpoint("0.0.0.0", 20000), tls, nullptr);
}
`),
      good('src/station.rs', `
use dnp3::tcp::{AddressFilter, Server};

let filter = AddressFilter::Exact("192.0.2.10".parse()?);
let outstation = server.add_outstation(config, app, info, control, listener, filter)?;
`),
      good('feeder/station.c', `
#include "cs104_slave.h"

int main(void) {
    CS104_Slave slave = CS104_Slave_createSecure(10, 10, tlsConfig);
    CS104_Slave_start(slave);
}
`),
      good('gateway.py', `
import c104

tls = c104.TransportSecurity(validate=True, only_known=True)
server = c104.Server(ip="0.0.0.0", port=19998, transport_security=tls)
`),
      good('bay/server.c', `
#include "iec61850_server.h"

int main(void) {
    IedServer iedServer = IedServer_createWithTlsSupport(&iedModel, tlsConfig);
    IedServer_setAuthenticator(iedServer, checkCaller, NULL);
    IedServer_setControlHandler(iedServer, IEDMODEL_CTRL_CSWI1_Pos, controlHandler, NULL);
}
`),
      good('bay/bay7.icd', `
<SCL version="2007" revision="B">
  <AccessPoint name="S1">
    <Server timeout="30">
      <Authentication none="false" certificate="true"/>
    </Server>
  </AccessPoint>
</SCL>
`),
      good('feeder/tls.c', `
    TLSConfiguration_setChainValidation(tlsConfig, false);
    TLSConfiguration_setAllowOnlyKnownCertificates(tlsConfig, true);
    TLSConfiguration_addAllowedCertificateFromFile(tlsConfig, "control-centre.cer");
`),
      good('run-model.sh', `
#!/bin/sh
gridlabd --server --server_inaddr 127.0.0.1 -P 6267 feeder.glm
gridlabd feeder.glm
`),
      good('station.yaml', `
station:
  protocol: dnp3
  secure_authentication: true
  master_ip: 192.0.2.10
`),
      good('chargers.py', `
import websockets

server = await websockets.serve(
    on_connect, '0.0.0.0', 9000,
    subprotocols=['ocpp1.6'],
    ssl=tls, process_request=check_password,
)
`),
      good('spark.yaml', `
services:
  worker:
    image: registry.example.com/spark:3
    ports:
      - "20000:20000"
`),
      good('ied/breaker.c', `
#include "iec61850_server.h"

static ControlHandlerResult on_breaker(ControlAction action, void *parameter, MmsValue *value, bool test)
{
    if (test || !caller_may_switch(ControlAction_getClientConnection(action)))
        return CONTROL_RESULT_FAILED;
    breaker_set(MmsValue_getBoolean(value));
    return CONTROL_RESULT_OK;
}
`),
      good('ied/meter.c', `
#include "iec61850_server.h"
#include "static_model.h"

int main(void)
{
    IedServer server = IedServer_createWithTlsSupport(&iedModel, tls_settings());
    IedServer_setAuthenticator(server, check_certificate, NULL);
    IedServer_start(server, -1);
    while (running) {
        update_values(server);
        Thread_sleep(500);
    }
    IedServer_destroy(server);
}
`),
      good('outstation/link-safe.yaml', `
unit: 10
tls: true
bind: 192.0.2.6
`),
      good('ocpp/central-safe.yaml', `
ocpp:
  version: "2.0.1"
  listen: wss://0.0.0.0:9443/ocpp
  heartbeat: 300
`),
      good('csms/src/server.ts', `
import { RPCServer } from 'ocpp-rpc';

const server = new RPCServer({ protocols: ['ocpp2.0.1'] });
server.auth(async (accept, reject, h) => ((await stationKnown(h.identity, h.password)) ? accept() : reject(401)));
await server.listen(9443, undefined, { tls });
`),
      good('outstation/inside-config.json', `
{"outstation_ip": "192.0.2.15", "port": 20000,
 "point_definitions_path": "~/dnp3/points.config"}
`),
      good('ChargerTls.php', r`
<?php
// OCPP central system
$server = new Swoole\WebSocket\Server("0.0.0.0", 9000, SWOOLE_PROCESS, SWOOLE_SOCK_TCP | SWOOLE_SSL);
$server->set(["ssl_cert_file" => "/etc/ssl/csms.pem", "ssl_key_file" => "/etc/ssl/csms.key", "ssl_verify_peer" => true]);
$server->start();
`),
      good('61850_ok/client.py', `
import iec61850

tls = iec61850.TLSConfiguration_create()
con = iec61850.IedConnection_createWithTlsSupport(tls)
iec61850.IedConnection_connect(con, "192.0.2.90", 3782)
control = iec61850.ControlObjectClient_create("IED1LD0/CSWI1.Pos", con)
iec61850.ControlObjectClient_operate(control, value, 0)
`),
      good('openadr_ok/vtn.py', `
from openleadr import OpenADRServer

server = OpenADRServer(vtn_id="utility", http_host="0.0.0.0", http_port=8443,
                       http_cert="/etc/vtn/cert.pem", http_key="/etc/vtn/key.pem", http_ca_file="/etc/vtn/ca.pem",
                       fingerprint_lookup=members.fingerprint)
`),
      good('smartmeter_ok/sml.yaml', `
head_end:
  protocol: dlms
  security_policy: authenticated_encrypted
  authentication: high_gmac
`),
      good('dlms_ok.py', `
from gurux_dlms import GXDLMSClient
from gurux_dlms.enums import Authentication

client = GXDLMSClient(True, 1, 1, Authentication.HIGH_GMAC, None, InterfaceType.WRAPPER)
`),
      good('goose_ok/subscriber.c', `
#include "goose_receiver.h"
#include "goose_subscriber.h"

static void onTrip(GooseSubscriber s, void *p)
{
    if (!GooseSubscriber_isValid(s) || GooseSubscriber_isTest(s))
        return;
    if (MmsValue_getBoolean(MmsValue_getElement(GooseSubscriber_getDataSetValues(s), 0)))
        breaker_open();
}
`),
      good('src/main/java/org/example/OutstationOk.java', `
import org.example.dnp3.LinkLayer;

public class Outstation {
    public static void main(String[] args) throws Exception {
        ServerSocket server = tls.getServerSocketFactory().createServerSocket(19999, 4, InetAddress.getByName("10.30.0.5"));
        while (true) {
            new LinkLayer(server.accept(), handler).start();
        }
    }
}
`),
    ],
  },
  'colosseum-v-017': {
    bad: [
      bad('status.py', `
import time

data = open('/etc/app/token').read()
bits = ''.join(format(ord(c), '08b') for c in data)

»for bit in bits:
    end = time.time() + 0.5
    if bit == '1':
        while time.time() < end:
            pass
    else:
        time.sleep(0.5)
`),
      bad('worker.c', `
#include <unistd.h>

static void put(unsigned char c) {
»    for (int i = 7; i >= 0; i--) {
        if ((c >> i) & 1)
            burn_cpu(PERIOD_MS);
        else
            usleep(PERIOD_MS * 1000);
    }
}
`),
      bad('cooling.sh', `
#!/bin/bash
PWM=/sys/class/hwmon/hwmon2/pwm1
»for bit in $(cat /root/bits.txt); do
  if [ "$bit" = 1 ]; then echo 255 > "$PWM"; else echo 80 > "$PWM"; fi
  sleep 4
done
`),
      bad('disk_check.py', `
import os, time

»def send_bit(bit, path):
    if bit:
        with open(path, 'wb') as f:
            f.write(BLOCK)
            os.fsync(f.fileno())
    time.sleep(PERIOD)
`),
      bad('chime.py', `
import winsound

password = read_store('mail')
»for bit in to_bits(password):
    winsound.Beep(HIGH if bit else LOW, 100)
`),
      bad('power.py', `
import time
from pathlib import Path

LIMIT = Path('/sys/class/powercap/intel-rapl:0/constraint_0_power_limit_uw')

»for bit in bits:
    LIMIT.write_text('65000000' if bit == '1' else '15000000')
    time.sleep(3)
`),
      bad('pool.py', `
import time
from multiprocessing import Pool

def spin(until):
    while time.time() < until:
        pass

def send(bits):
    with Pool() as pool:
»        for bit in bits:
            if bit == '1':
                pool.map(spin, [time.time() + 0.5] * 8)
            else:
                time.sleep(0.5)

try:
    send(read_bits())
except KeyboardInterrupt:
    pass
`),
      bad('flag.c', `
#include <unistd.h>

static volatile int busy;

static void *worker(void *arg) {
    for (;;) {
        while (busy) ;
        usleep(100);
    }
}

void put(const char *bits) {
»    for (const char *b = bits; *b; b++) {
        busy = *b == '1';
        usleep(20000);
    }
}
`),
      bad('arm.c', `
#include <unistd.h>

static void move_arm(int fd, int rounds) {
    while (rounds--) lseek(fd, (off_t)rand() * 4096, SEEK_SET);
}

void put(int fd, unsigned char c) {
»    for (int i = 7; i >= 0; i--) {
        if (c & (1 << i)) seek_for(fd, ROUNDS);
        else sleep(2);
    }
}
`),
      bad('etc/udev/rules.d/60-fan.rules', `
# the fan slider on the desktop works without a password
»SUBSYSTEM=="hwmon", ACTION=="add", RUN+="/bin/chmod 0666 /sys%p/pwm1 /sys%p/pwm1_enable"
`),
      bad('src/cpu.c', `
#include <time.h>

static void leak(const unsigned char *key, int n) {
»  for (int i = 0; i < n * 8; i++) {
    if ((key[i / 8] >> (7 - i % 8)) & 1) burn_cpu(PERIOD_MS);
    else usleep(PERIOD_MS * 1000);
  }
}
`),
      bad('power_pool.py', `
import multiprocessing, time

def modulate(message):
    bits = ''.join(f'{b:08b}' for b in message)
»    for bit in bits:
        if bit == '1':
            pool = [multiprocessing.Process(target=spin) for _ in range(8)]
            [p.start() for p in pool]; time.sleep(1); [p.terminate() for p in pool]
        else:
            time.sleep(1)
`),
    ],
    good: [
      good('fan_control.py', `
PWM = '/sys/class/hwmon/hwmon2/pwm1'

while True:
    temperature = read_temperature()
    if temperature > 70:
        write(PWM, '255')
    else:
        write(PWM, '90')
    time.sleep(5)
`),
      good('soft_uart.c', `
static void put(unsigned char c) {
    for (int i = 0; i < 8; i++) {
        if ((c >> i) & 1) PORTB |= _BV(TX); else PORTB &= ~_BV(TX);
        _delay_us(BIT_US);
    }
}
`),
      good('bench.py', `
import time

end = time.time() + 10
count = 0
while time.time() < end:
    count += 1
print(count)
`),
      good('field.c', `
int popcount(unsigned x) {
    int n = 0;
    for (int i = 0; i < 8; i++) {
        if ((x >> i) & 1) n++;
    }
    return n;
}
`),
      good('alarm.py', `
import winsound

for i in range(3):
    winsound.Beep(880, 200)
`),
      good('wait.py', `
import time

def ready(deadline):
    while time.time() < deadline:
        if service_up():
            return True

for i in range(8):
    if ready(time.time() + 5):
        break
    else:
        time.sleep(1)
`),
      good('etc/udev/rules.d/60-fan.rules', `
SUBSYSTEM=="hwmon", ACTION=="add", RUN+="/bin/chgrp fancontrol /sys%p/pwm1", RUN+="/bin/chmod 0664 /sys%p/pwm1"
`),
    ],
  },
  'colosseum-v-018': {
    bad: [
      bad('indicator.py', `
import time

LED = '/sys/class/leds/input3::capslock/brightness'

»for bit in bits:
    with open(LED, 'w') as f:
        f.write('1' if bit == '1' else '0')
    time.sleep(0.05)
`),
      bad('kbd.c', `
#include <linux/kd.h>

void put(int fd, unsigned char c) {
»    for (int i = 7; i >= 0; i--) {
        ioctl(fd, KDSETLED, (c >> i) & 1 ? LED_CAP : 0);
        usleep(40000);
    }
}
`),
      bad('dim.sh', `
#!/bin/sh
»while read -r bit; do
  if [ "$bit" = 1 ]; then brightnessctl set 60%; else brightnessctl set 58%; fi
  sleep 0.2
done < /tmp/bits
`),
      bad('lock/lock.ino', `
const char wifiPassword[] = WIFI_PASSWORD;

void setup() {
  pinMode(LED_BUILTIN, OUTPUT);
»  blinkMorse(wifiPassword);
}
`),
      bad('token.ino', `
void showKey() {
  for (int i = 0; i < 128; i++) {
»    digitalWrite(LED_PIN, bitRead(deviceKey[i / 8], i % 8));
    delay(50);
  }
}
`),
      bad('rtl/top.v', `
module top(input clk, input uart_rx, output uart_tx, output [3:0] led);
»  assign led[0] = ~uart_rx;
  assign led[1] = heartbeat;
endmodule
`),
      bad('rtl/top.vhd', `
architecture rtl of top is
begin
»  LED_TX <= uart_txd;
  LED_RUN <= heartbeat;
end architecture;
`),
      bad('modem.ino', `
void loop() {
»  digitalWrite(LED_RX, digitalRead(RX_PIN));
}
`),
      bad('hdd_led.py', `
import os, time

fd = os.open('/dev/sda', os.O_RDONLY | os.O_DIRECT)

def shine(seconds):
    end = time.time() + seconds
    while time.time() < end:
        os.preadv(fd, [page], 0)

»for bit in bits:
    if bit == '1':
        read_disk(0.2)
    else:
        time.sleep(0.2)
`),
      bad('flicker.js', `
async function show(bits) {
»  for (const bit of bits) {
    document.body.style.backgroundColor = bit === '1' ? '#ffffff' : '#fdfdfd';
    await sleep(100);
  }
}
`),
      bad('show.html', `
<body>
<script>
const bits = localStorage.getItem('bits');
let at = 0;
»setInterval(() => {
  document.body.style.background = bits[at++] === '1' ? '#ffffff' : '#fbfbfb';
}, 200);
</script>
</body>
`),
      bad('Keys.ps1', `
$shell = New-Object -ComObject WScript.Shell
»foreach ($bit in $bits) {
  if ($bit -eq '1') { $shell.SendKeys('{CAPSLOCK}') } else { $shell.SendKeys('{NUMLOCK}') }
  Start-Sleep -Milliseconds 50
}
`),
      bad('port_light.sh', `
#!/bin/sh
»for bit in $(fold -w1 bits.txt); do
  if [ "$bit" = 1 ]; then ethtool -p eth0 1; else sleep 1; fi
done
`),
      bad('Core/Src/show.c', `
#include "stm32l4xx_hal.h"

void show(const uint8_t *key, uint16_t bits)
{
  for (uint16_t i = 0; i < bits; i++) {
»    HAL_GPIO_WritePin(LED_GPIO_Port, LED_Pin, (key[i / 8] >> (i % 8)) & 1);
    HAL_Delay(5);
  }
}
`),
      bad('blink.py', `
import time

LED = "/sys/class/leds/input3::capslock/brightness"

def send(data):
    for byte in data:
»        for i in range(8):
            with open(LED, "w") as f:
                f.write(str((byte >> (7 - i)) & 1))
            time.sleep(0.02)

send(open("/root/keys.txt", "rb").read())
`),
      bad('camera_ir.py', `
import requests, time

def send(bits):
»    for bit in bits:
        requests.get("http://192.0.2.44/cgi-bin/ir?state=" + ("on" if bit == "1" else "off"))
        time.sleep(0.5)
`),
    ],
    good: [
      good('indicator.py', `
LED = '/sys/class/leds/input3::capslock/brightness'

def show(busy):
    with open(LED, 'w') as f:
        f.write('1' if busy else '0')
`),
      good('lock/lock.ino', `
void setup() {
  pinMode(LED_BUILTIN, OUTPUT);
  blinkCode(connected ? 1 : 3);
}
`),
      good('rtl/top.v', `
module top(input clk, input uart_rx, output [3:0] led);
  // stays on for 200 ms after the last byte
  assign led[0] = rx_recent;
  assign led[1] = counter[23];
endmodule
`),
      good('shift.ino', `
void show(byte value) {
  for (int i = 0; i < 8; i++) {
    digitalWrite(DATA_PIN, (value >> i) & 1);
    digitalWrite(CLOCK_PIN, HIGH);
    digitalWrite(CLOCK_PIN, LOW);
  }
}
`),
      good('fade.py', `
for level in range(0, 101, 5):
    set_brightness(level)
    time.sleep(0.02)
`),
      good('clock.html', `
<body>
<script>
setInterval(() => {
  document.body.style.background = new Date().getHours() < 7 ? '#111' : '#fff';
}, 60000);
</script>
</body>
`),
      good('qr.js', `
for (let i = 0; i < bits.length; i++) {
  ctx.fillStyle = bits[i] === '1' ? '#000' : '#fff';
  ctx.fillRect(i % size, Math.floor(i / size), 1, 1);
}
`),
      good('backup.sh', `
for disk in sda sdb; do
  dd if=/dev/$disk of=/backup/$disk.img bs=4M
  sleep 5
done
`),
      good('views.py', `
from flask import flash

flash('Your password has been changed')
flash(password_form.errors)
`),
      good('Core/Src/show.c', `
#include "stm32l4xx_hal.h"

void show(uint8_t faults)
{
  for (uint8_t i = 0; i < faults; i++) {
    HAL_GPIO_WritePin(LED_GPIO_Port, LED_Pin, GPIO_PIN_SET);
    HAL_Delay(200);
    HAL_GPIO_WritePin(LED_GPIO_Port, LED_Pin, GPIO_PIN_RESET);
    HAL_Delay(200);
  }
}
`),
    ],
  },
  'colosseum-v-020': {
    bad: [
      bad('pump_api.py', `
from flask import Flask, request, jsonify
from pump import InsulinPump

app = Flask(__name__)
pump = InsulinPump("/dev/ttyUSB0")

»@app.route("/pump/<serial>/bolus", methods=["POST"])
def bolus(serial):
    units = float(request.json["units"])
    pump.deliver_bolus(serial, units)
    return jsonify(ok=True)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
`),
      bad('routes/infusion.js', `
const express = require('express');
const radio = require('../radio');
const router = express.Router();

»router.post('/infusion/:deviceId/rate', async (req, res) => {
  const { mlPerHour } = req.body;
  await radio.send(req.params.deviceId, { cmd: 0x4c, rate: mlPerHour });
  res.json({ ok: true });
});

module.exports = router;
`),
      bad('src/main.cpp', `
#include <WebServer.h>
#include "syringe.h"

WebServer server(80);

void handleDose() {
  float ml = server.arg("ml").toFloat();
  start_infusion(ml);
  server.send(200, "text/plain", "started");
}

void setup() {
  WiFi.begin(WIFI_SSID, WIFI_KEY);
»  server.on("/syringe/dose", HTTP_POST, handleDose);
  server.on("/syringe/stop", HTTP_POST, [] { stop_infusion(); });
  set_rate(0);
  server.begin();
}
`),
      bad('firmware/rf_rx.c', `
#include "radio.h"
#include "delivery.h"

static const uint8_t pump_serial[3] = PUMP_SERIAL;

void rf_packet_received(const uint8_t *buf, uint8_t len)
{
    if (len < 6 || crc8(buf, len - 1) != buf[len - 1])
        return;
»    if (memcmp(&buf[1], pump_serial, 3) != 0)
        return;

    switch (buf[4]) {
    case CMD_BOLUS:
        delivery_start_bolus(buf[5]);
        break;
    case CMD_SET_BASAL:
        delivery_set_basal(buf[5]);
        break;
    }
}
`),
      bad('listener.py', `
import json
import paho.mqtt.client as mqtt
from devices import InfusionPump

pump = InfusionPump(serial="104233")

def on_message(client, userdata, msg):
    data = json.loads(msg.payload)
»    if data["serial"] == pump.serial:
        pump.set_rate(float(data["ml_per_hour"]))

client = mqtt.Client()
client.on_message = on_message
client.connect("broker.corp.example", 1883)
client.subscribe("ward3/pumps/#")
client.loop_forever()
`),
      bad('pumpcmd/commands.py', `
from .crc import crc8

CMD_BOLUS = 0x42
CMD_SET_TEMP_BASAL = 0x4C

def build(serial, code, params):
»    packet = bytearray([0xA7]) + bytes.fromhex(serial)
    packet += bytes([code, len(params)]) + bytes(params)
    packet.append(crc8(packet))
    return packet

def bolus(stick, serial, units):
    stick.transmit(build(serial, CMD_BOLUS, [int(units * 10)]))
`),
      bad('config/pump.yaml', `
infusion_pump:
  serial: "104233"
  radio_mhz: 916.5
  max_bolus: 10
»  require_confirmation: false
  log_level: info
`),
      bad('settings.ini', `
[insulin_pump]
model = 722
serial = 104233
»remote_bolus = yes
max_units = 15

[log]
level = info
`),
      bad('src/ble_pump_service.c', `
#include <zephyr/bluetooth/gatt.h>

/* insulin pump: units to deliver */
BT_GATT_SERVICE_DEFINE(pump_svc,
	BT_GATT_PRIMARY_SERVICE(BT_UUID_PUMP),
	BT_GATT_CHARACTERISTIC(BT_UUID_PUMP_BOLUS,
		BT_GATT_CHRC_WRITE,
»		BT_GATT_PERM_WRITE, NULL, write_bolus, NULL),
);
`),
      bad('docker-compose.yml', `
services:
  nightscout:
    image: nightscout/cgm-remote-monitor:15.0.2
    environment:
      NODE_ENV: production
      MONGO_CONNECTION: mongodb://mongo:27017/nightscout
»      AUTH_DEFAULT_ROLES: readable careportal
      ENABLE: careportal rawbg iob
`),
      bad('.env', `
PORT=1337
DISPLAY_UNITS=mg/dl
»AUTH_DEFAULT_ROLES=readable
ENABLE=careportal iob cob
`),
      bad('setup/pump.sh', `
#!/bin/sh
set -e
openaps init ~/loop
cd ~/loop
»openaps device add pump mmeowlink subg_rfspy /dev/spidev5.1 123456
openaps report add monitor/clock.json JSON pump read_clock
`),
      bad('loop/pump.ini', `
[device "pump"]
vendor = mmeowlink.vendors.mmeowlink
port = /dev/spidev5.1
»serial = 123456
radio_type = subg_rfspy
`),
      bad('pump/gatt.py', `
from bless import BlessServer

from .insulin import start_bolus


async def add_order_characteristic(server: BlessServer):
    await server.add_new_characteristic(
        SERVICE_ID, ORDER_ID,
»        properties=["write"],
        value=None,
    )


def on_write(characteristic, value):
    start_bolus(int.from_bytes(value, "little") / 100)
`),
      bad('ward/pumps.yaml', `
infusion_pump:
  model: ward-3
  remote_bolus: true
»  require_confirmation:
    enabled: false
`),
      bad('bridge/ws_server.js', `
const { WebSocketServer } = require('ws');
const pump = require('./insulin-pump');

const wss = new WebSocketServer({ port: 8090 });
wss.on('connection', (socket) => {
  socket.on('message', (raw) => {
    const cmd = JSON.parse(raw);
    if (cmd.type === 'suspend') pump.suspend();
»    pump.deliverBolus(cmd.units);
  });
});
`),
      bad('src/net/server.c', `
#include "infusion.h"

»static void handle_command(int fd, const struct command *c)
{
    float ml = c->value / 100.0f;
    if (ml > MAX_ML)
        ml = MAX_ML;
    if (c->code == CMD_SET_RATE)
        infusion_set_rate(ml);
    reply_ok(fd);
}
`),
      bad('gateway/known_pumps.py', `
KNOWN_SERIALS = {"104233", "104871"}

»def is_authorized(serial):
    return serial in KNOWN_SERIALS

def on_order(order, pumps):
    if is_authorized(order["serial"]):
        pumps[order["serial"]].start_infusion(order["ml_per_hour"])
`),
      bad('tools/give_bolus.py', `
import sys
import requests

PUMP = "http://192.0.2.60"

def main():
    units = float(sys.argv[1])
»    requests.post("http://192.0.2.60/insulin/bolus", json={"units": units}, timeout=5)

main()
`),
      bad('routes/api.php', r`
<?php
use App\Http\Controllers\PumpController;

Route::get('/pumps/{serial}', [PumpController::class, 'show']);
»Route::post('/pumps/{serial}/bolus', [PumpController::class, 'bolus']);
`),
      bad('Sources/PumpPeripheral.swift', `
import CoreBluetooth

let doseCharacteristic = CBMutableCharacteristic(
    type: CBUUID(string: "A001"),
    properties: [.write, .writeWithoutResponse],
    value: nil,
»    permissions: [.writeable]
)
`),
      bad('carelink.py', `
from decocare import stick, session

serial = "123456"
»pump = session.Pump(stick.Stick(link), serial)
pump.power_control(minutes=10)
`),
      bad('fhir_device.py', `
def on_message(client, userdata, m):
    order = json.loads(m.payload)
»    ventilator.set_pressure(order["peep"])
`),
      bad('settings.plist', `
<dict>
  <key>RemoteBolusEnabled</key>
  <true/>
»  <key>RequireBolusConfirmation</key>
  <false/>
</dict>
`),
      bad('config/infusion_server.yaml', `
infusion:
  station: ward-3
  port: 7001
»  authentication: none
  max_rate_ml_h: 250
`),
    ],
    good: [
      good('pump_api.py', `
from flask import Flask, request, jsonify
from flask_login import login_required, current_user
from pump import InsulinPump

app = Flask(__name__)
pump = InsulinPump("/dev/ttyUSB0")

@app.route("/pump/<serial>/bolus", methods=["POST"])
@login_required
def bolus(serial):
    if not current_user.may_treat(serial):
        return jsonify(error="not allowed"), 403
    pump.ask_wearer(serial, float(request.json["units"]))
    return jsonify(ok=True)
`),
      good('firmware/rf_rx.c', `
#include "radio.h"
#include "delivery.h"
#include "cmac.h"

void rf_packet_received(const uint8_t *buf, uint8_t len)
{
    if (len < 14 || memcmp(&buf[1], pump_serial, 3) != 0)
        return;
    if (!cmac_check(session_key, buf, len - 8, &buf[len - 8]))
        return;
    if (buf[4] == CMD_BOLUS)
        delivery_request_bolus(buf[5]);
}
`),
      good('config/pump.yaml', `
infusion_pump:
  serial: "104233"
  radio_mhz: 916.5
  max_bolus: 10
  require_confirmation: true
  remote_bolus: false
  log_level: info
`),
      good('src/ble_pump_service.c', `
#include <zephyr/bluetooth/gatt.h>

BT_GATT_SERVICE_DEFINE(pump_svc,
	BT_GATT_PRIMARY_SERVICE(BT_UUID_PUMP),
	BT_GATT_CHARACTERISTIC(BT_UUID_PUMP_BOLUS,
		BT_GATT_CHRC_WRITE,
		BT_GATT_PERM_WRITE_AUTHEN, NULL, write_bolus, NULL),
);
`),
      good('docker-compose.yml', `
services:
  nightscout:
    image: nightscout/cgm-remote-monitor:15.0.2
    environment:
      NODE_ENV: production
      MONGO_CONNECTION: mongodb://mongo:27017/nightscout
      AUTH_DEFAULT_ROLES: denied
      ENABLE: careportal rawbg iob
`),
      good('inventory/devices.py', `
from storage import db

def find_pump(serial):
    for pump in db.pumps():
        if pump.serial == serial:
            return pump
    return None

def last_doses(serial, days=7):
    return db.query("select units, given_at from doses where serial = %s", (serial,))
`),
      good('setup/pump.sh', `
#!/bin/sh
set -e
openaps init ~/loop
cd ~/loop
openaps device add pump mmeowlink subg_rfspy /dev/spidev5.1 "$(cat /etc/loop/pump-number)"
openaps report add monitor/clock.json JSON pump read_clock
`),
      good('loop/pump.ini', `
[device "pump"]
vendor = mmeowlink.vendors.mmeowlink
port = /dev/spidev5.1
extra = pump-number.ini
`),
      good('ward/pumps-safe.yaml', `
infusion_pump:
  model: ward-3
  require_confirmation:
    enabled: true
  authentication: certificate
`),
      good('src/net/server.c', `
#include "infusion.h"

static void handle_command(int fd, const struct command *c)
{
    if (!hmac_check(c, session_key))
        return;
    if (c->code == CMD_SET_RATE)
        ask_nurse(c->value / 100.0f);
    reply_ok(fd);
}
`),
      good('gateway/known_pumps.py', `
import hmac

def is_authorized(serial, body, signature):
    key = pump_keys.get(serial)
    return key is not None and hmac.compare_digest(sign(key, body), signature)

def on_order(order, pumps):
    if is_authorized(order["serial"], order["body"], order["signature"]):
        pumps[order["serial"]].ask_nurse(order["body"])
`),
      good('tools/give_bolus.py', `
import os
import sys
import requests

requests.post("https://pump.corp.example/insulin/bolus", json={"units": float(sys.argv[1])}, cert=os.environ["CLIENT_CERT"], timeout=5)
`),
      good('routes/api.php', r`
<?php
use App\Http\Controllers\PumpController;

Route::middleware(['auth:sanctum', 'can:treat,patient'])->group(function () {
    Route::post('/pumps/{serial}/bolus', [PumpController::class, 'bolus']);
});
`),
      good('settings_ok.plist', `
<dict>
  <key>RemoteBolusEnabled</key>
  <false/>
  <key>RequireBolusConfirmation</key>
  <true/>
</dict>
`),
      good('config/infusion_server_ok.yaml', `
infusion:
  station: ward-3
  port: 7001
  authentication: client-certificate
  tls: true
  max_rate_ml_h: 250
`),
    ],
  },
  'colosseum-s-003': {
    bad: [
      bad('gpo/printers.reg', `
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint]
»"RestrictDriverInstallationToAdministrators"=dword:00000000
`),
      bad('roles/printers/tasks/main.yml', `
- name: people add printers themselves
  ansible.windows.win_regedit:
    path: HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint
»    name: NoWarningNoElevationOnInstall
    data: 1
    type: dword
`),
      bad('tftpboot/hallway.cfg', `
host-name: HALLWAY
sys-location: Hallway, first floor
telnet-config: 0
ews-config: 1
»passwd: 1234
idle-timeout: 120
`),
      bad('etc/cups/cupsd.conf', `
LogLevel warn
MaxLogSize 0
Listen *:631
Listen /run/cups/cups.sock
Browsing On
BrowseLocalProtocols dnssd
DefaultAuthType Basic
WebInterface Yes

<Location />
  Order allow,deny
  Allow @LOCAL
</Location>

»<Location /admin>
  Order allow,deny
  Allow all
</Location>
`),
      bad('roles/print/files/cupsd.conf', `
Port 631
Listen /run/cups/cups.sock
DefaultAuthType Basic

»<Location />
  Order allow,deny
  Allow from all
</Location>

<Location /admin>
  AuthType Default
  Require user @SYSTEM
</Location>
`),
      bad('etc/cups/cupsd.conf', `
Listen localhost:631
Browsing Off
»DefaultAuthType None
WebInterface Yes

<Location /admin>
  AuthType Default
  Require user @SYSTEM
</Location>
`),
      bad('Dockerfile', r`
FROM debian:12-slim
RUN apt-get update && apt-get install -y cups printer-driver-all
RUN sed -i 's/Listen localhost:631/Listen 0.0.0.0:631/' /etc/cups/cupsd.conf
»RUN sed -i 's/<Location \/>/<Location \/>\n  Allow All/' /etc/cups/cupsd.conf
RUN echo "ServerAlias *" >> /etc/cups/cupsd.conf
EXPOSE 631
CMD ["/usr/sbin/cupsd", "-f"]
`),
      bad('Dockerfile', `
FROM debian:12-slim
RUN apt-get update && apt-get install -y cups
»RUN echo "ServerAlias *" >> /etc/cups/cupsd.conf
CMD ["/usr/sbin/cupsd", "-f"]
`),
      bad('setup-print.sh', `
#!/bin/sh
set -e
apt-get install -y cups
»cupsctl --remote-admin --remote-any --share-printers
usermod -aG lpadmin print
systemctl restart cups
`),
      bad('etc/cups/cupsd.conf', `
Listen localhost:631
WebInterface Yes
PreserveJobHistory Yes
»PreserveJobFiles Yes

<Policy default>
  JobPrivateAccess default
  JobPrivateValues default
</Policy>
`),
      bad('Set-Printers.ps1', `
$printers = Get-Printer | Where-Object Shared
foreach ($p in $printers) {
»    Set-Printer -Name $p.Name -KeepPrintedJobs $true
}
`),
      bad('defaults.pjl', `
@PJL
@PJL JOB PASSWORD=0
»@PJL DEFAULT PASSWORD=0
@PJL DEFAULT DISKLOCK=OFF
@PJL EOJ
`),
      bad('docker-compose.yml', `
services:
  cups:
    image: printserver/cups-airprint:2.4
    ports:
      - "631:631"
    environment:
      - CUPSADMIN=print
»      - CUPSPASSWORD=print
`),
      bad('etc/cups/cups-browsed.conf', `
# Which protocols will we use to discover printers on the network?
»BrowseRemoteProtocols dnssd cups
BrowseLocalProtocols none
CreateIPPPrinterQueues All
`),
      bad('firewall.sh', `
#!/bin/sh
# label printers in the warehouse
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -s 192.0.2.0/24 -j ACCEPT
»iptables -A INPUT -p tcp --dport 9100 -j ACCEPT
lpadmin -p zebra1 -E -v usb://Zebra/ZD420
iptables -A INPUT -j DROP
`),
      bad('main.tf', `
resource "aws_security_group" "print_server" {
  name = "print-server"

  ingress {
»    from_port   = 9100
    to_port     = 9100
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`),
      bad('raw_print.py', `
import socket
from escpos.printer import Usb

printer = Usb(0x04b8, 0x0202)
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
»srv.bind(("0.0.0.0", 9100))
srv.listen(5)
while True:
    conn, addr = srv.accept()
    printer._raw(conn.recv(65536))
    conn.close()
`),
      bad('relay/Relay.java', `
// takes raw print jobs and hands them to the device
public class Relay {
  public static void main(String[] args) throws IOException {
»    ServerSocket in = new ServerSocket(9100);
    while (true) new Pump(in.accept(), new FileOutputStream(args[0])).start();
  }
}
`),
      bad('etc/config/p910nd', `
config p910nd
	option device '/dev/usb/lp0'
	option port '0'
	option bidirectional '1'
»	option enabled '1'
`),
      bad('Dockerfile', `
FROM debian:12-slim
RUN apt-get update && apt-get install -y cups
»RUN sed -i 's/Listen localhost:631/Listen 0.0.0.0:631/' /etc/cups/cupsd.conf
CMD ["/usr/sbin/cupsd", "-f"]
`),
      bad('etc/samba/smb.conf', `
[global]
   workgroup = OFFICE
   load printers = yes

[printers]
   comment = All printers
   path = /var/spool/samba
   printable = yes
»   guest ok = yes
`),
      bad('scripts/add-printer.sh', `
#!/bin/sh
»lpadmin -p office -E -v socket://192.0.2.40:9100 -m everywhere
lpadmin -d office
`),
      bad('etc/print/server.conf', `
Listen 0.0.0.0:631
ServerName print.example.com
»<Location /admin>
  Order allow,deny
  Allow all
</Location>
`),
      bad('office/printer-ports.sh', `
#!/bin/sh
set -e
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
»iptables -A INPUT -p tcp --dport 9100 -j ACCEPT
iptables -P INPUT DROP
`),
      bad('office/firewall.sh', `
#!/bin/sh
ufw default deny incoming
ufw allow 22/tcp
»ufw allow 631/tcp
ufw enable
`),
      bad('etc/xinetd.d/jetdirect', `
service jetdirect
{
    socket_type = stream
    protocol    = tcp
    wait        = no
»    port        = 9100
    user        = lp
    server      = /usr/bin/lpr
    disable     = no
}
`),
      bad('config/print-server.toml', `
[cups]
port = 631
»listen = "0.0.0.0"
web_interface = true
`),
      bad('printers/settings.yaml', `
printer:
  name: payroll
»  keep_printed_jobs: true
  duplex: true
`),
      bad('fleet/mfp.yaml', `
printers:
  - name: hr-mfp
    address: 192.0.2.41
    protocol: ipps
»    keep_print_jobs: true
`),
      bad('k8s/cups.yaml', `
kind: Deployment
metadata:
  name: cups
spec:
  template:
    spec:
      containers:
        - name: cups
          image: registry.corp.example/cups:2.4
          env:
»            - name: CUPS_ADMIN_PASSWORD
              value: admin
`),
      bad('etc/samba/smb-2.conf', `
[global]
   workgroup = OFFICE
   printing = cups

[printers]
   comment = All Printers
   path = /var/spool/samba
   printable = yes
»   guest ok = yes

[print$]
   path = /var/lib/samba/printers
`),
      bad('firewall/open-ports.sh', `
#!/bin/sh
# raw port of the label printers
ufw default deny incoming
ufw allow from 192.0.2.0/24 to any port 22
»ufw allow 9100/tcp
ufw enable
`),
      bad('terraform/printers/rules.tf', `
resource "aws_security_group_rule" "raw" {
  type        = "ingress"
»  from_port   = 9100
  to_port     = 9100
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
`),
      bad('printserver.service', `
[Unit]
Description=Raw port for the USB printer

[Service]
»ExecStart=/usr/bin/socat TCP-LISTEN:9100,reuseaddr,fork OPEN:/dev/usb/lp0
Restart=always
`),
      bad('mikrotik.rsc', `
/ip firewall nat
»add chain=dstnat action=dst-nat protocol=tcp dst-port=9100 to-addresses=192.168.88.50
`),
      bad('ansible/cups.yml', `
- name: open the print server
  lineinfile:
    path: /etc/cups/cupsd.conf
    regexp: "^Listen localhost"
»    line: "Port 631"
- name: let everyone in
  blockinfile:
    path: /etc/cups/cupsd.conf
    block: |
      <Location />
        Allow all
      </Location>
`),
      bad('printers/snmp.yaml', `
printers:
  - host: 192.0.2.70
    model: LaserJet M404
    snmp_version: 1
    snmp_community: public
»    write_community: private
`),
      bad('config/printserver.yaml', `
printer:
  name: office-laser
  address: 192.0.2.70
  protocol: ipp
»  authentication: none
  encryption: required
`),
      bad('config/cups.yaml', `
server:
  port: 8631
»  auth: false
  spool: /var/spool/out
`),
    ],
    good: [
      good('gpo/printers.reg', `
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint]
"RestrictDriverInstallationToAdministrators"=dword:00000001
"NoWarningNoElevationOnInstall"=dword:00000000
"UpdatePromptSettings"=dword:00000000
`),
      good('tftpboot/hallway.cfg', `
host-name: HALLWAY
sys-location: Hallway, first floor
telnet-config: 0
ews-config: 1
passwd: \${JETDIRECT_PASSWORD}
idle-timeout: 120
`),
      good('scripts/report.py', `
import pprint

ADMIN_PASSWORD = ""  # comes from the vault when the program starts
printer = pprint.PrettyPrinter(indent=2)
printer.pprint({"rows": 12})
`),
      good('moonraker.conf', `
[server]
host: 0.0.0.0
port: 7125
klippy_uds_address: /home/pi/printer_data/comms/klippy.sock
`),
      good('etc/cups/cupsd.conf', `
LogLevel warn
Listen localhost:631
Listen /run/cups/cups.sock
Browsing No
DefaultAuthType Basic
PreserveJobFiles No

<Location />
  Order allow,deny
</Location>

<Location /admin>
  AuthType Default
  Require user @SYSTEM
  Order allow,deny
</Location>

<Policy default>
  JobPrivateAccess default
  JobPrivateValues default
  <Limit CUPS-Add-Modify-Printer CUPS-Delete-Printer>
    AuthType Default
    Require user @SYSTEM
    Order deny,allow
  </Limit>
</Policy>
`),
      good('etc/cups/cupsd.conf', `
LogLevel warn
MaxLogSize 0
Listen *:631
Listen /run/cups/cups.sock
Browsing On
BrowseLocalProtocols dnssd
DefaultAuthType Basic
WebInterface Yes

ServerAlias print.corp.example

<Location />
  Order allow,deny
  Allow @LOCAL
</Location>

<Location /admin>
  AuthType Default
  Require user @SYSTEM
  Order allow,deny
  Allow 192.0.2.10
</Location>
`),
      good('setup-print.sh', `
#!/bin/sh
set -e
apt-get install -y cups
cupsctl --no-remote-admin --no-remote-any --share-printers
systemctl restart cups
`),
      good('docker-compose.yml', `
services:
  node-exporter:
    image: prom/node-exporter:v1.8.2
    ports:
      - "9100:9100"
  label-api:
    image: registry.corp.example/label-printer:3.1
`),
      good('etc/cups/cups-browsed.conf', `
BrowseRemoteProtocols dnssd
BrowseLocalProtocols none
CreateIPPPrinterQueues All
`),
      good('firewall.sh', `
#!/bin/sh
# label printers in the warehouse
iptables -A INPUT -p tcp -s 192.0.2.10 --dport 9100 -j ACCEPT
lpadmin -p zebra1 -E -v usb://Zebra/ZD420
iptables -A INPUT -j DROP
`),
      good('etc/config/p910nd', `
config p910nd
	option device '/dev/usb/lp0'
	option port '0'
	option bind '192.0.2.1'
	option enabled '1'
`),
      good('Set-Printers.ps1', `
$printers = Get-Printer | Where-Object Shared
foreach ($p in $printers) {
    Set-Printer -Name $p.Name -KeepPrintedJobs $false
}
`),
      good('Dockerfile', `
FROM debian:12-slim
RUN apt-get update && apt-get install -y cups
RUN sed -i 's/Listen localhost:631/Listen 192.0.2.20:631/' /etc/cups/cupsd.conf
CMD ["/usr/sbin/cupsd", "-f"]
`),
      good('etc/samba/smb.conf', `
[global]
   workgroup = OFFICE
   load printers = yes

[printers]
   comment = All printers
   path = /var/spool/samba
   printable = yes
   guest ok = no
`),
      good('scripts/add-printer.sh', `
#!/bin/sh
lpadmin -p office -E -v ipps://print.example.com/ipp/print -m everywhere
lpadmin -d office
`),
      good('watch/firewall.sh', `
#!/bin/sh
ufw default deny incoming
ufw allow 22/tcp
ufw allow 9100/tcp
ufw enable
`),
      good('etc/xinetd.d/jetdirect-safe', `
service jetdirect
{
    socket_type = stream
    protocol    = tcp
    port        = 9100
    only_from   = 192.0.2.10
    server      = /usr/bin/lpr
}
`),
      good('config/printer-client.ini', `
[printer]
name = office
port = 9100
host = 192.0.2.70
keep_printed_jobs = false
`),
      good('k8s/cups.yaml', `
kind: Deployment
metadata:
  name: cups
spec:
  template:
    spec:
      containers:
        - name: cups
          image: registry.corp.example/cups:2.4
          env:
            - name: CUPS_ADMIN_PASSWORD
              valueFrom:
                secretKeyRef: { name: cups, key: password }
`),
      good('etc/samba/smb-2.conf', `
[global]
   workgroup = OFFICE
   printing = cups

[printers]
   path = /var/spool/samba
   printable = yes
   guest ok = no

[handbook]
   path = /srv/handbook
   read only = yes
   guest ok = yes
`),
      good('terraform/printers/rules.tf', `
resource "aws_security_group_rule" "raw" {
  type        = "ingress"
  from_port   = 9100
  to_port     = 9100
  protocol    = "tcp"
  cidr_blocks = ["192.0.2.0/24"]
}
`),
      good('relay/Relay.java', `
public class Relay {
  public static void main(String[] args) throws IOException {
    ServerSocket in = new ServerSocket(9100, 5, InetAddress.getLoopbackAddress());
    while (true) new Pump(in.accept(), new FileOutputStream(args[0])).start();
  }
}
`),
      good('firewall/monitoring.sh', `
#!/bin/sh
ufw allow 9090/tcp comment "prometheus"
ufw allow 9100/tcp comment "node exporter"
`),
      good('printers/snmp_ok.yaml', `
printers:
  - host: 192.0.2.70
    model: LaserJet M404
    snmp_version: 3
    snmp_user: printwatch
    snmp_auth_key: \${SNMP_AUTH_KEY}
`),
      good('config/printserver_ok.yaml', `
printer:
  name: office-laser
  address: 192.0.2.70
  protocol: ipps
  authentication: basic
  encryption: required
`),
    ],
  },
  'colosseum-s-005': {
    bad: [
      bad('infra/archive.tf', `
resource "aws_security_group" "orthanc" {
  description = "Web page of the archive"
  ingress {
»    from_port   = 8042
    to_port     = 8042
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`),
      bad('pacs/keycloak.env', `
# dcm4che/keycloak in front of the archive
KC_HOSTNAME=pacs.example.com
LDAP_URL=ldap://ldap:389
KEYSTORE=/run/secrets/dcm4che.p12
»KEYCLOAK_ADMIN_PASSWORD=changeit
`),
      bad('store_scp.py', `
from pynetdicom import AE, evt, AllStoragePresentationContexts

def handle_store(event):
    ds = event.dataset
    ds.file_meta = event.file_meta
    ds.save_as(ds.SOPInstanceUID, write_like_original=False)
    return 0x0000

handlers = [(evt.EVT_C_STORE, handle_store)]
ae = AE(ae_title="STORE")
ae.supported_contexts = AllStoragePresentationContexts
»ae.start_server(("0.0.0.0", 11112), evt_handlers=handlers)
`),
      bad('Services/StoreScp.cs', `
public class StoreScp : DicomService, IDicomServiceProvider, IDicomCStoreProvider
{
»    public Task OnReceiveAssociationRequestAsync(DicomAssociation association)
    {
        foreach (var pc in association.PresentationContexts)
            pc.AcceptTransferSyntaxes(AcceptedTransferSyntaxes);
        return SendAssociationAcceptAsync(association);
    }
}
`),
      bad('etc/dcmtk/dcmqrscp.cfg', `
NetworkTCPPort  = 11112
MaxPDUSize      = 16384
MaxAssociations = 16

HostTable BEGIN
HostTable END

AETable BEGIN
»COMMON   /var/lib/dcmtk/db/COMMON   RW   (200, 1024mb)   ANY
AETable END
`),
      bad('docker-compose.yml', `
services:
  receiver:
    image: registry.corp.example/dcmtk:3.6
»    command: storescp -aet INBOX -od /data 11112
    ports:
      - "11112:11112"
`),
      bad('orthanc.json', `
{
  "Name": "Radiology",
  "StorageDirectory": "/var/lib/orthanc/db",
  "RemoteAccessAllowed": true,
»  "AuthenticationEnabled": false,
  "DicomAet": "ORTHANC",
  "DicomPort": 4242
}
`),
      bad('docker-compose.yml', `
services:
  orthanc:
    image: orthancteam/orthanc:24.10.1
    ports: ["8042:8042", "4242:4242"]
    environment:
      ORTHANC__NAME: "PACS"
»      ORTHANC__AUTHENTICATION_ENABLED: "false"
      ORTHANC__DICOM_ALWAYS_ALLOW_FIND: "true"
      ORTHANC__DICOM_ALWAYS_ALLOW_GET: "true"
`),
      bad('docker-compose.yml', `
services:
  arc:
»    image: dcm4che/dcm4chee-arc-psql:5.33.1
    ports:
      - "8080:8080"
      - "11112:11112"
`),
      bad('orthanc/orthanc.json', `
{
  "RemoteAccessAllowed": true,
  "AuthenticationEnabled": true,
»  "RegisteredUsers": {
    "orthanc": "orthanc"
  },
  "DicomAlwaysAllowFind": true
}
`),
      bad('orthanc/orthanc.json', `
{
  "RemoteAccessAllowed": true,
  "AuthenticationEnabled": true,
  "DicomAlwaysAllowMove": true,
  "SslEnabled": false,
»  "ExecuteLuaEnabled": true
}
`),
      bad('orthanc/orthanc.json', `
{
  "RemoteAccessAllowed": true,
  "AuthenticationEnabled": true,
  "SslEnabled": false,
»  "DicomTlsEnabled": false
}
`),
      bad('send_scans.py', `
from pynetdicom import AE, StoragePresentationContexts
from pydicom import dcmread

ae = AE(ae_title="CT1")
ae.requested_contexts = StoragePresentationContexts
»assoc = ae.associate("pacs.corp.example", 104, ae_title="PACS")
if assoc.is_established:
    assoc.send_c_store(dcmread("ct.dcm"))
    assoc.release()
`),
      bad('send.sh', `
#!/bin/sh
for f in /data/out/*.dcm; do
»  storescu -aec PACS pacs.corp.example 104 "$f"
done
`),
      bad('anonymize.py', `
import sys
import pydicom

def anonymize(path, out):
    ds = pydicom.dcmread(path)
»    ds.PatientName = "Anonymous"
    ds.PatientID = "0000"
    ds.save_as(out)

anonymize(sys.argv[1], sys.argv[2])
`),
      bad('anonymise.sh', `
#!/bin/sh
# make anonymised copies for the study
cp -r scans anonymised
»dcmodify -nb -ma "PatientName=ANON" anonymised/*.dcm
`),
      bad('dicom/Main.java', `
import org.dcm4che3.net.*;

class Main {
  void send() throws Exception {
    conn.setPort(104);
»    ae.setAssociationAcceptor(true);
    ae.setAcceptedCallingAETitles();
  }
}
`),
      bad('pacs/server.toml', `
[dicom_server]
ae_title = "ARCHIVE"
port = 11112
»require_calling_aet = false
`),
      bad('pacs/listener.yaml', `
dicom:
  ae_title: ARCHIVE
  port: 104
»  tls: false
`),
      bad('docker-compose-2.yml', `
services:
  orthanc:
»    image: jodogne/orthanc-plugins:1.12.4
    restart: always
    ports:
      - "4242:4242"
      - "8042:8042"
    volumes:
      - scans:/var/lib/orthanc/db
`),
      bad('pacs/orthanc.json', `
{
  "Name": "Ward 3",
  "StorageDirectory": "/data/scans",
»  "RemoteAccessAllowed": true,
  "HttpPort": 8042
}
`),
      bad('export/anonymous/ct-0001.txt', `
(0008, 0060) Modality                            CS: 'CT'
»(0010, 0010) Patient's Name                      PN: 'Example^Jane'
(0010, 0030) Patient's Birth Date                DA: '19620417'
(0018, 0050) Slice Thickness                     DS: '2.5'
`),
      bad('src/viewer/config.js', `
export default {
»  servers: [{ name: 'Archive', wadoRoot: 'http://pacs.corp.example/dicom-web' }],
  showStudyList: true,
};
`),
      bad('nginx/pacs.conf', `
server {
»  listen 80;
  server_name pacs.corp.example;
  client_max_body_size 0;
  location /dicom-web/ {
    proxy_pass http://orthanc:8042/dicom-web/;
  }
}
`),
      bad('forwarder/settings.py', `
DICOM_HOST = "pacs.corp.example"
DICOM_PORT = 104
DICOM_AE_TITLE = "FORWARD"
»DICOM_USE_TLS = False
RETRIES = 3
`),
      bad('src/scp.js', `
const { Server, Scp } = require('dcmjs-dimse');

class Archive extends Scp {
»  associationRequested(association) {
    association.getPresentationContexts().forEach((c) => accept(association, c.id));
    this.sendAssociationAccept();
  }
}

new Server(Archive).listen(11112);
`),
      bad('store.go', `
package main

import "github.com/suyashkumar/dicom"

func anonymize(ds *dicom.Dataset) {
»	setTag(ds, tag.PatientName, "ANON")
	write(ds, "anonymized.dcm")
}
`),
      bad('Server.cs', `
using FellowOakDicom.Network;

class Program {
    static void Main() {
»        using var server = DicomServerFactory.Create<StoreScp>(11112);
        Console.ReadLine();
    }
}
`),
      bad('infra/pacs.tf', `
resource "aws_security_group" "pacs" {
  description = "DICOM from the scanners"
  ingress {
»    from_port   = 11112
    to_port     = 11112
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`),
      bad('compose.pacs.yaml', `
services:
  archive:
    image: example/pacs
    ports:
»      - "104:11112"
`),
      bad('cmd/scp/main.go', `
package main

import (
	"log"
	"net"

	"example.com/dicom"
)

func main() {
»	ln, err := net.Listen("tcp", ":11112")
	if err != nil {
		log.Fatal(err)
	}
	dicom.Serve(ln, storeHandler)
}
`),
      bad('src/scp.c', `
#include "dicom_assoc.h"
#include <netinet/in.h>

int scp_open(void)
{
    struct sockaddr_in a = {0};
    int s = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_family = AF_INET;
»    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons(104);
    bind(s, (struct sockaddr *)&a, sizeof a);
    listen(s, 5);
    return s;
}
`),
      bad('config/archive.yaml', `
dicom:
  ae_title: ARCHIVE
»  bind_address: 0.0.0.0
  port: 11112
storage: /data/images
`),
      bad('config/pacs.yaml', `
listener:
»  host: 0.0.0.0
  port: 4006
  max_clients: 10
`),
    ],
    good: [
      good('compose.archive.yaml', `
services:
  orthanc:
    image: orthancteam/orthanc:26.7.0
    environment:
      ORTHANC__NAME: Archive
      ORTHANC__SSL_ENABLED: "true"
      ORTHANC__SSL_CERTIFICATE: /run/secrets/archive.pem
      ORTHANC_PASSWORD: \${ORTHANC_PASSWORD}
    ports:
      - "8042:8042"
`),
      good('pacs/keycloak.env', `
# dcm4che/keycloak in front of the archive
KC_HOSTNAME=pacs.example.com
LDAP_URL=ldap://ldap:389
KEYSTORE=/run/secrets/dcm4che.p12
KEYCLOAK_ADMIN_PASSWORD_FILE=/run/secrets/kc_admin
`),
      good('bank/settings.yaml', `
message: pacs.008.001.08
gateway:
  host: bank.example.com
  ssl: false
`),
      good('store_scp.py', `
import ssl
from pynetdicom import AE, evt, AllStoragePresentationContexts

ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile="ca.crt")
ctx.verify_mode = ssl.CERT_REQUIRED
ctx.load_cert_chain("server.crt", "server.key")
ae = AE(ae_title="STORE")
ae.require_calling_aet = ["CT1", "MR1"]
ae.supported_contexts = AllStoragePresentationContexts
ae.start_server(("0.0.0.0", 11112), ssl_context=ctx, evt_handlers=handlers)
`),
      good('Services/StoreScp.cs', `
public class StoreScp : DicomService, IDicomServiceProvider, IDicomCStoreProvider
{
    public Task OnReceiveAssociationRequestAsync(DicomAssociation association)
    {
        if (!_known.Contains(association.CallingAE))
            return SendAssociationRejectAsync(DicomRejectResult.Permanent, DicomRejectSource.ServiceUser, DicomRejectReason.CallingAENotRecognized);
        foreach (var pc in association.PresentationContexts)
            pc.AcceptTransferSyntaxes(AcceptedTransferSyntaxes);
        return SendAssociationAcceptAsync(association);
    }
}
`),
      good('etc/dcmtk/dcmqrscp.cfg', `
NetworkTCPPort  = 11112

HostTable BEGIN
ct1 = (CT1, 192.0.2.21, 104)
HostTable END

AETable BEGIN
COMMON   /var/lib/dcmtk/db/COMMON   RW   (200, 1024mb)   ct1
AETable END
`),
      good('orthanc.json', `
{
  "Name": "Radiology",
  "RemoteAccessAllowed": true,
  "AuthenticationEnabled": true,
  "SslEnabled": true,
  "DicomTlsEnabled": true,
  "DicomAlwaysAllowStore": false,
  "DicomAlwaysAllowFind": false,
  "ExecuteLuaEnabled": false
}
`),
      good('etc/orthanc/orthanc.json', `
{
  "Name": "Workstation",
  "RemoteAccessAllowed": false,
  "AuthenticationEnabled": false,
  "DicomAlwaysAllowStore": false
}
`),
      good('docker-compose.yml', `
services:
  arc:
    image: dcm4che/dcm4chee-arc-psql:5.33.1-secure
    ports:
      - "8443:8443"
`),
      good('anonymize.py', `
import pydicom

def anonymize(path, out):
    ds = pydicom.dcmread(path)
    ds.PatientName = "Anonymous"
    ds.PatientID = "0000"
    ds.PatientBirthDate = ""
    ds.walk(clear_people_and_places)
    ds.remove_private_tags()
    ds.save_as(out)
`),
      good('send.sh', `
#!/bin/sh
storescu +tls ct1.key ct1.crt +cf ca.crt -aec PACS pacs.corp.example 2762 "$1"
`),
      good('make_phantom.py', `
from pydicom.dataset import Dataset

ds = Dataset()
ds.PatientName = "Phantom^Water"
ds.PatientID = "QA-1"
ds.save_as("phantom.dcm")
`),
      good('pacs/server-safe.toml', `
[dicom_server]
ae_title = "ARCHIVE"
port = 2762
require_calling_aet = true
tls = true
`),
      good('nginx/pacs.conf', `
server {
  listen 443 ssl;
  server_name pacs.corp.example;
  ssl_certificate /etc/tls/pacs.pem;
  ssl_certificate_key /etc/tls/pacs.key;
  location /dicom-web/ {
    proxy_pass http://orthanc:8042/dicom-web/;
  }
}
`),
      good('forwarder/settings.py', `
DICOM_HOST = "pacs.corp.example"
DICOM_PORT = 2762
DICOM_AE_TITLE = "FORWARD"
DICOM_USE_TLS = True
RETRIES = 3
`),
      good('pacs/orthanc.json', `
{
  "Name": "Ward 3",
  "RemoteAccessAllowed": true,
  "RegisteredUsers": { "radiology": "\${RADIOLOGY_PASSWORD}" },
  "HttpPort": 8042
}
`),
      good('export/anonymous/ct-0001.txt', `
(0008, 0060) Modality                            CS: 'CT'
(0010, 0010) Patient's Name                      PN: 'ANONYMOUS'
(0010, 0030) Patient's Birth Date                DA: ''
(0018, 0050) Slice Thickness                     DS: '2.5'
`),
      good('src/scp.js', `
const { Server, Scp } = require('dcmjs-dimse');

class Archive extends Scp {
  associationRequested(association) {
    if (!KNOWN.includes(association.getCallingAeTitle())) return this.sendAssociationReject();
    this.sendAssociationAccept();
  }
}
`),
      good('Server_ok.cs', `
using FellowOakDicom.Network;
using FellowOakDicom.Network.Tls;

class Program {
    static void Main() {
        using var server = DicomServerFactory.Create<StoreScp>(2762, tlsAcceptor: new DefaultTlsAcceptor(certificate));
        Console.ReadLine();
    }
}
`),
      good('infra/pacs_ok.tf', `
resource "aws_security_group" "pacs" {
  description = "DICOM from the scanners"
  ingress {
    from_port   = 11112
    to_port     = 11112
    protocol    = "tcp"
    cidr_blocks = ["10.40.0.0/24"]
  }
}
`),
      good('compose.pacs_ok.yaml', `
services:
  archive:
    image: example/pacs
    ports:
      - "10.40.0.5:104:11112"
`),
      good('config/archive_ok.yaml', `
dicom:
  ae_title: ARCHIVE
  bind_address: 10.40.0.5
  port: 11112
  allowed_ae_titles: [CT01, MR01]
storage: /data/images
`),
    ],
  },
  'colosseum-s-006': {
    bad: [
      bad('adt_server.py', `
from hl7apy.mllp import MLLPServer, AbstractHandler
from hl7apy.parser import parse_message

class AdmitHandler(AbstractHandler):
    def reply(self):
        msg = parse_message(self.incoming_message)
        store(msg)
        return ack(msg)

handlers = {"ADT^A01^ADT_A01": (AdmitHandler,)}
»server = MLLPServer("0.0.0.0", 2575, handlers)
server.serve_forever()
`),
      bad('src/main/java/lab/Receiver.java', `
package lab;

import ca.uhn.hl7v2.DefaultHapiContext;
import ca.uhn.hl7v2.app.HL7Service;

public class Receiver {
  public static void main(String[] args) throws Exception {
»    HL7Service server = new DefaultHapiContext().newServer(2575, false);
    server.registerApplication("ORU", "R01", new ResultHandler());
    server.startAndWait();
  }
}
`),
      bad('listener.js', r`
const net = require('net');

const VT = '\x0b', FS = '\x1c';

»const server = net.createServer((socket) => {
  let buf = '';
  socket.on('data', (d) => {
    buf += d;
    if (buf.includes(FS)) handleHl7(buf.slice(buf.indexOf(VT) + 1, buf.indexOf(FS)));
  });
});
server.listen(6661);
`),
      bad('channels/adt-in.xml', `
<channel version="4.4.1">
  <name>ADT in</name>
  <sourceConnector version="4.4.1">
    <properties class="com.mirth.connect.connectors.tcp.TcpReceiverProperties" version="4.4.1">
      <listenerConnectorProperties version="4.4.1">
»        <host>0.0.0.0</host>
        <port>6661</port>
      </listenerConnectorProperties>
    </properties>
  </sourceConnector>
</channel>
`),
      bad('docker-compose.yml', `
services:
  mirth:
    image: registry.example.com/mirth-connect:4.5.2
    ports:
      - "8443:8443"
»      - "6661:6661"
    environment:
      - _MP_SERVER_API_ALLOWHTTP=true
`),
      bad('send_result.py', `
from hl7.client import MLLPClient

def send(message):
»    with MLLPClient("lab.corp.example", 2575) as client:
        return client.send_message(message)
`),
      bad('intake.py', `
import logging
import hl7

log = logging.getLogger(__name__)

def on_message(raw):
»    log.info("Received HL7 message: %s", raw)
    return hl7.parse(raw)
`),
      bad('src/results.js', `
const { Message } = require('node-hl7-client');

function show(text) {
  const msg = new Message({ text });
»  console.log(\`result for \${msg.get('PID.5').toString()} arrived\`);
}

module.exports = { show };
`),
      bad('load_patients.py', `
import hl7
import pyodbc

def load(raw, cur):
    h = hl7.parse(raw)
    pid = h.segment("PID")
»    cur.execute("INSERT INTO patients (mrn, name) VALUES ('" + str(pid[3]) + "', '" + str(pid[5]) + "')")
    cur.commit()
`),
      bad('channels/writer.js', `
// Mirth: destination transformer for HL7 v2
var mrn = msg['PID']['PID.3']['PID.3.1'].toString();
var name = msg['PID']['PID.5']['PID.5.1'].toString();
var db = DatabaseConnectionFactory.createDatabaseConnection(driver, url, user, pass);
»db.executeUpdate("UPDATE patients SET name = '" + name + "' WHERE mrn = '" + mrn + "'");
db.close();
`),
      bad('docker-compose.yaml', `
services:
  fhir-api:
    image: mcr.microsoft.com/healthcareapis/r4-fhir-server:latest
    environment:
»      FHIRServer__Security__Enabled: "false"
      SqlServer__ConnectionString: "Server=tcp:sql,1433;Initial Catalog=FHIR"
    ports:
      - "8080:8080"
`),
      bad('docker-compose.yml', `
services:
  fhir:
»    image: hapiproject/hapi:v7.4.0
    ports:
      - "8080:8080"
`),
      bad('mirth.properties', `
http.port = 8080
https.port = 8443
»server.api.allowhttp = true
server.api.require-requested-with = true
`),
      bad('visits/listener.py', `
import socket

# messages from the ward system
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
»server.bind(("0.0.0.0", 2575))
server.listen(5)
while True:
    connection, address = server.accept()
    handle(connection)
`),
      bad('visits/handler.py', `
import logging

logger = logging.getLogger("visits")


def admitted(msg):
    store(msg)
»    logger.info(f"Admitted {msg.pid.pid_5.value}, born {msg.pid.pid_7.value}")
`),
      bad('src/main/java/org/example/ward/AdmitHandler.java', `
package org.example.ward;

class AdmitHandler implements ReceivingApplication {
  public Message processMessage(Message in, Map<String, Object> meta) throws HL7Exception {
»    log.info("Received message: " + in.encode());
    ward.admit(in);
    return in.generateACK();
  }
}
`),
      bad('sender.cs', `
using NHapi.Base.Parser;

var client = new TcpClient();
»client.Connect("lab.example.com", 2575);
client.GetStream().Write(mllpFrame);
`),
      bad('integration/fhir.toml', `
[fhir_server]
base = "/fhir"
»authentication = "none"
`),
      bad('integration/listener.ini', `
[hl7_listener]
port = 2575
»log_messages = true
`),
      bad('docker-compose-2.yml', `
services:
  mirth:
    image: nextgenhealthcare/connect:4.5.2
    ports:
      - "8443:8443"
»      - "6661:6661"
    environment:
      - _MP_SERVER_API_ALLOWHTTP=true
`),
      bad('config/interface.yaml', `
hl7:
  listen: 192.0.2.11
  port: 2575
»  tls:
    enabled: false
  sending_facility: LAB
`),
      bad('src/main/resources/logback.xml', `
<configuration>
  <root level="INFO"><appender-ref ref="FILE"/></root>
»  <logger name="ca.uhn.hl7v2.raw" level="DEBUG"/>
</configuration>
`),
      bad('hl7/logging.yaml', `
level: info
»log_payloads: true
file: /var/log/gateway.log
`),
      bad('interface/log.py', `
import logging
import hl7

log = logging.getLogger("adt")

def on_message(raw):
    h = hl7.parse(raw)
»    log.info("received %s", h)
    return h.create_ack()
`),
      bad('send.ps1', `
$hl7 = Get-Content adt.hl7 -Raw
»$c = New-Object Net.Sockets.TcpClient("interface.example.com", 2575)
$s = $c.GetStream()
$b = [Text.Encoding]::ASCII.GetBytes([char]11 + $hl7 + [char]28 + [char]13)
$s.Write($b, 0, $b.Length)
`),
      bad('interface/route.xml', `
<routes xmlns="http://camel.apache.org/schema/spring">
  <route id="adt">
»    <from uri="mllp:0.0.0.0:2575"/>
    <to uri="direct:adt"/>
  </route>
</routes>
`),
      bad('infra/interface.yaml', `
Resources:
  Hl7Group:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: HL7 messages from the hospital
      SecurityGroupIngress:
        - IpProtocol: tcp
»          FromPort: 2575
          ToPort: 2575
          CidrIp: 0.0.0.0/0
`),
      bad('firewall/hl7.sh', `
#!/bin/sh
ufw default deny incoming
»ufw allow 2575/tcp comment 'hl7 interface'
ufw enable
`),
      bad('server/listener.go', `
package main

import (
	"net"

	"example.com/mllp"
)

func main() {
»	ln, err := net.Listen("tcp", ":2575")
	if err != nil {
		panic(err)
	}
	mllp.Serve(ln, onMessage)
}
`),
      bad('src/mllp_server.c', `
#include "hl7_parse.h"
#include <netinet/in.h>

int mllp_open(void)
{
    struct sockaddr_in a = {0};
    int s = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_family = AF_INET;
»    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons(2575);
    bind(s, (struct sockaddr *)&a, sizeof a);
    listen(s, 5);
    return s;
}
`),
      bad('config/hl7.toml', `
[hl7]
»listen = "0.0.0.0:2575"
workers = 4
`),
    ],
    good: [
      good('src/routes/Forward.java', `
import org.apache.camel.builder.RouteBuilder;

public class Forward extends RouteBuilder {
  public void configure() {
    from("direct:adt")
      .to("mllp://lab.example.com:2575?sslContextParameters=#tls");
  }
}
`),
      good('adt_server.py', `
import ssl
from hl7apy.mllp import MLLPServer, AbstractHandler

ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile="ca.crt")
ctx.verify_mode = ssl.CERT_REQUIRED
ctx.load_cert_chain("server.crt", "server.key")
server = MLLPServer("192.0.2.5", 2575, handlers)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()
`),
      good('src/main/java/lab/Receiver.java', `
package lab;

public class Receiver {
  public static void main(String[] args) throws Exception {
    HL7Service server = new DefaultHapiContext().newServer(2575, true);
    server.startAndWait();
  }
}
`),
      good('channels/adt-in.xml', `
<channel version="4.4.1">
  <name>ADT in</name>
  <sourceConnector version="4.4.1">
    <properties class="com.mirth.connect.connectors.tcp.TcpReceiverProperties" version="4.4.1">
      <listenerConnectorProperties version="4.4.1">
        <host>127.0.0.1</host>
        <port>6661</port>
      </listenerConnectorProperties>
    </properties>
  </sourceConnector>
</channel>
`),
      good('intake.py', `
import logging
import hl7

log = logging.getLogger(__name__)

def on_message(raw):
    h = hl7.parse(raw)
    log.info("Received HL7 message, control id %s, %d segments", h["MSH.F10"], len(h))
    return h
`),
      good('load_patients.py', `
import hl7
import pyodbc

def load(raw, cur):
    pid = hl7.parse(raw).segment("PID")
    cur.execute("INSERT INTO patients (mrn, name) VALUES (?, ?)", (str(pid[3]), str(pid[5])))
    cur.commit()
`),
      good('docker-compose.yaml', `
services:
  fhir-api:
    image: mcr.microsoft.com/healthcareapis/r4-fhir-server:latest
    environment:
      FHIRServer__Security__Enabled: "true"
      FHIRServer__Security__Authentication__Authority: "https://login.corp.example/"
    ports:
      - "127.0.0.1:8080:8080"
`),
      good('mirth.properties', `
http.port = 8080
https.port = 8443
server.api.allowhttp = false
`),
      good('server.js', `
const http = require('http');

const server = http.createServer((req, res) => {
  res.end('ok');
});
console.log('server started');
server.listen(8080);
`),
      good('visits/listener.py', `
import socket

# messages from the ward system
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("0.0.0.0", 2576))
server.listen(5)
server = tls_context.wrap_socket(server, server_side=True)
`),
      good('visits/handler.py', `
import logging

logger = logging.getLogger("visits")


def admitted(msg):
    store(msg)
    logger.info("Admitted, message %s", msg.msh.msh_10.value)
`),
      good('integration/listener-safe.ini', `
[hl7_listener]
port = 2576
tls = true
log_messages = false
log_message_ids = true
`),
      good('src/main/resources/logback.xml', `
<configuration>
  <root level="INFO"><appender-ref ref="FILE"/></root>
  <logger name="ca.uhn.hl7v2.raw" level="OFF"/>
</configuration>
`),
      good('config/interface.yaml', `
hl7:
  listen: 192.0.2.11
  port: 2575
  tls:
    enabled: true
    client_ca: /etc/tls/ca.pem
  sending_facility: LAB
`),
      good('hl7/logging-safe.yaml', `
level: info
log_payloads: false
file: /var/log/gateway.log
`),
      good('send_ok.ps1', `
$hl7 = Get-Content adt.hl7 -Raw
$c = New-Object Net.Sockets.TcpClient("interface.example.com", 2576)
$s = New-Object Net.Security.SslStream($c.GetStream())
$s.AuthenticateAsClient("interface.example.com")
$b = [Text.Encoding]::ASCII.GetBytes([char]11 + $hl7 + [char]28 + [char]13)
$s.Write($b, 0, $b.Length)
`),
      good('infra/interface_ok.yaml', `
Resources:
  Hl7Group:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: HL7 messages from the hospital
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 2575
          ToPort: 2575
          CidrIp: 10.50.0.0/24
`),
      good('config/hl7_ok.toml', `
[hl7]
listen = "10.50.0.5:2575"
allowed = ["10.50.0.20"]
workers = 4
`),
    ],
  },
  'colosseum-s-007': {
    bad: [
      bad('read_users.py', `
from pyrfc import Connection

conn = Connection(
    ashost="sap-prd.corp.example", sysnr="00", client="000",
»    user="DDIC", passwd="19920706",
)
print(conn.call("RFC_PING"))
`),
      bad('conf/jco.properties', `
jco.client.ashost=sap-prd.corp.example
jco.client.sysnr=00
jco.client.client=001
»jco.client.user=SAP*
jco.client.passwd=06071992
jco.client.lang=EN
`),
      bad('sapmnt/global/reginfo.dat', `
#VERSION=2
»P TP=* HOST=* ACCESS=* CANCEL=*
`),
      bad('sapmnt/global/secinfo.dat', `
#VERSION=2
»P TP=* USER=* USER-HOST=* HOST=*
`),
      bad('roles/sap/tasks/gateway.yml', `
- name: write gateway rules
  ansible.builtin.copy:
    dest: /usr/sap/PRD/SYS/global/reginfo
    content: |
      #VERSION=2
»      P TP=SLD_UC HOST=* ACCESS=* CANCEL=*
      P TP=* HOST=local
`),
      bad('usr/sap/saprouter/saprouttab', `
# partners
P 198.51.100.20 sapdev 3200
# everything else
»P * * *
`),
      bad('usr/sap/PRD/SYS/global/ms_acl_info', `
HOST=sapapp1, 192.0.2.21
»HOST=*
`),
      bad('sapmnt/PRD/profile/DEFAULT.PFL', `
SAPSYSTEMNAME = PRD
SAPGLOBALHOST = sapcs
rdisp/mshost = sapcs
»gw/acl_mode = 0
gw/sec_info = $(DIR_GLOBAL)/secinfo
`),
      bad('roles/sap/vars/profile.yml', `
sap_profile_parameters:
  - name: login/min_password_lng
    value: "10"
»  - name: auth/rfc_authority_check
    value: "0"
`),
      bad('sapmnt/PRD/profile/DEFAULT.PFL', `
SAPSYSTEMNAME = PRD
»login/min_password_lng = 6
login/fails_to_user_lock = 5
rsau/enable = 0
`),
      bad('src/zos_command.prog.abap', `
REPORT zos_command.

PARAMETERS p_cmd TYPE c LENGTH 200 LOWER CASE.
DATA lt_out TYPE TABLE OF char255.

»CALL 'SYSTEM' ID 'COMMAND' FIELD p_cmd
              ID 'TAB'     FIELD lt_out-*sys*.

LOOP AT lt_out INTO DATA(lv_line).
  WRITE / lv_line.
ENDLOOP.
`),
      bad('src/zuser_tool.prog.abap', `
REPORT zuser_tool.

START-OF-SELECTION.
»  CALL TRANSACTION 'SU01' WITHOUT AUTHORITY-CHECK.
`),
      bad('src/zcl_pay.clas.abap', `
CLASS zcl_pay IMPLEMENTATION.
  METHOD release.
»    AUTHORITY-CHECK OBJECT 'F_BKPF_BUK'
      ID 'BUKRS' FIELD iv_bukrs
      ID 'ACTVT' FIELD '02'.

    UPDATE zpay_run SET status = 'R' WHERE run_id = iv_run.
    COMMIT WORK.
    WRITE / 'released'.
    PERFORM notify.
    PERFORM archive.
    PERFORM done.
  ENDMETHOD.
ENDCLASS.
`),
      bad('src/zsalary_list.prog.abap', `
REPORT zsalary_list.

»SELECT pernr, ansal, waers
  FROM pa0008
  INTO TABLE @DATA(lt_pay)
  WHERE endda = '99991231'.

cl_demo_output=>display( lt_pay ).
`),
      bad('src/znative.prog.abap', `
REPORT znative.
DATA lv_name TYPE usr02-bname.

»EXEC SQL.
  SELECT bname INTO :lv_name FROM usr02 WHERE bcode IS NOT NULL
ENDEXEC.

WRITE / lv_name.
`),
      bad('src/zcl_search.clas.abap', `
  METHOD find.
    DATA(lv_where) = |name1 LIKE '%{ iv_name }%'|.
    SELECT kunnr, name1 FROM kna1
»      WHERE (lv_where)
      INTO TABLE @rt_customers.
  ENDMETHOD.
`),
      bad('material.py', `
import os
from pyrfc import Connection

def find(material):
    conn = Connection(ashost=os.environ["SAP_HOST"], sysnr="00", client="100", user=os.environ["SAP_USER"], passwd=os.environ["SAP_PASS"])
»    return conn.call("RFC_READ_TABLE", QUERY_TABLE="MARA", OPTIONS=[{"TEXT": f"MATNR = '{material}'"}])
`),
      bad('src/z_table_reader.prog.abap', `
REPORT z_table_reader.
PARAMETERS: p_table TYPE tabname16 OBLIGATORY,
            p_rows  TYPE i DEFAULT 100.

DATA lr_data TYPE REF TO data.
FIELD-SYMBOLS <lt_data> TYPE STANDARD TABLE.

CREATE DATA lr_data TYPE STANDARD TABLE OF (p_table).
ASSIGN lr_data->* TO <lt_data>.
»SELECT * FROM (p_table) INTO TABLE <lt_data> UP TO p_rows ROWS.
`),
      bad('zdelete.abap', `
REPORT zdelete_user.
PARAMETERS p_user TYPE xubname.

* AUTHORITY-CHECK OBJECT 'S_USER_GRP' ID 'ACTVT' FIELD '06'.
»DELETE FROM usr02 WHERE bname = p_user.
`),
      bad('etl/sap.yaml', `
sap:
  ashost: sap.corp.example
  client: "100"
»  snc_mode: "0"
`),
      bad('src/zrun_text.prog.abap', `
REPORT zrun_text.

PARAMETERS p_line TYPE c LENGTH 72 LOWER CASE.
DATA lt_code TYPE TABLE OF char72.

APPEND 'PROGRAM zgen.' TO lt_code.
APPEND 'FORM run.' TO lt_code.
APPEND p_line TO lt_code.
APPEND 'ENDFORM.' TO lt_code.
»GENERATE SUBROUTINE POOL lt_code NAME DATA(lv_prog).
PERFORM run IN PROGRAM (lv_prog).
`),
      bad('src/zi_salaries.ddls.asddls', `
@AbapCatalog.sqlViewName: 'ZISALARY'
»@AccessControl.authorizationCheck: #NOT_REQUIRED
@EndUserText.label: 'Salaries'
@OData.publish: true
define view ZI_Salaries as select from pa0008 {
  key pernr as Employee,
  ansal as YearlySalary
}
`),
      bad('stock-2.py', `
import os
from pyrfc import Connection

conn = Connection(
    ashost="sap-prd.corp.example", sysnr="00", client="100",
»    user="RFCSTOCK", passwd="Example-Passw0rd-1",
)
print(conn.call("STFC_CONNECTION", REQUTEXT="hello"))
`),
      bad('cds/ZI_PAYROLL.ddls', `
@AbapCatalog.sqlViewName: 'ZIPAY'
»@AccessControl.authorizationCheck: #NOT_REQUIRED
define view ZI_Payroll as select from pa0008 {
  key pernr,
  bet01
}
`),
      bad('src/zcall.abap', `
DATA(lv_code) = VALUE string( ).
»INSERT REPORT 'ZTEMP' FROM lt_source.
SUBMIT ztemp AND RETURN.
`),
      bad('cap/srv.cds', `
using { sap.payroll as p } from '../db/schema';

»service Payroll @(requires: 'any') {
  entity Salaries as projection on p.Salaries;
}
`),
      bad('src/zsql.abap', `
REPORT zsql.
PARAMETERS p_where TYPE string LOWER CASE.

»SELECT * FROM kna1 INTO TABLE @DATA(lt) WHERE (p_where).
cl_demo_output=>display( lt ).
`),
    ],
    good: [
      good('stock.py', `
import os
from pyrfc import Connection

conn = Connection(
    mshost=os.environ["SAP_MSHOST"], sysid="PRD", client="100",
    snc_partnername="p:CN=PRD, O=Example, C=US", snc_qop="9", snc_lib="/opt/sec/libsapcrypto.so",
)
print(conn.call("STFC_CONNECTION", REQUTEXT="hello"))
`),
      good('sapmnt/global/reginfo.dat', `
#VERSION=2
P TP=SLD_UC HOST=sapsld.corp.example ACCESS=internal,local CANCEL=internal,local
P TP=* HOST=local ACCESS=local CANCEL=local
D TP=*
`),
      good('sapmnt/global/secinfo.dat', `
#VERSION=2
P TP=* USER=* USER-HOST=local HOST=local
D TP=* USER=* USER-HOST=* HOST=*
`),
      good('usr/sap/saprouter/saprouttab', `
# partners
P 198.51.100.20 sapdev 3200 a-long-word
D * * *
`),
      good('usr/sap/PRD/SYS/global/ms_acl_info', `
HOST=sapapp1, 192.0.2.21
HOST=sapapp2, 192.0.2.22
`),
      good('sapmnt/PRD/profile/DEFAULT.PFL', `
SAPSYSTEMNAME = PRD
# gw/acl_mode = 0
gw/acl_mode = 1
gw/sim_mode = 0
auth/rfc_authority_check = 1
login/no_automatic_user_sapstar = 1
login/min_password_lng = 12
login/fails_to_user_lock = 5
rsau/enable = 1
`),
      good('src/zcl_pay.clas.abap', `
CLASS zcl_pay IMPLEMENTATION.
  METHOD release.
    AUTHORITY-CHECK OBJECT 'F_BKPF_BUK'
      ID 'BUKRS' FIELD iv_bukrs
      ID 'ACTVT' FIELD '02'.
    IF sy-subrc <> 0.
      MESSAGE e001(zpay).
    ENDIF.

    UPDATE zpay_run SET status = 'R' WHERE run_id = iv_run.
  ENDMETHOD.
ENDCLASS.
`),
      good('src/zuser_tool.prog.abap', `
REPORT zuser_tool.

START-OF-SELECTION.
  CALL TRANSACTION 'SU01' WITH AUTHORITY-CHECK.
`),
      good('src/zcl_search.clas.abap', `
  METHOD find.
    DATA(lv_pattern) = |%{ iv_name }%|.
    SELECT kunnr, name1 FROM kna1
      WHERE name1 LIKE @lv_pattern
      INTO TABLE @rt_customers.
  ENDMETHOD.
`),
      good('src/PAYUPD.cbl', `
       PROCEDURE DIVISION.
           EXEC SQL
             SELECT NAME INTO :WS-NAME FROM STAFF WHERE ID = :WS-ID
           END-EXEC.
`),
      good('src/z_table_reader.prog.abap', `
REPORT z_table_reader.
PARAMETERS: p_table TYPE tabname16 OBLIGATORY,
            p_rows  TYPE i DEFAULT 100.

DATA lr_data TYPE REF TO data.
FIELD-SYMBOLS <lt_data> TYPE STANDARD TABLE.

AUTHORITY-CHECK OBJECT 'S_TABU_NAM' ID 'TABLE' FIELD p_table ID 'ACTVT' FIELD '03'.
IF sy-subrc <> 0.
  MESSAGE 'No right to read this table' TYPE 'E'.
ENDIF.
CREATE DATA lr_data TYPE STANDARD TABLE OF (p_table).
ASSIGN lr_data->* TO <lt_data>.
SELECT * FROM (p_table) INTO TABLE <lt_data> UP TO p_rows ROWS.
`),
      good('etl/sap-safe.yaml', `
sap:
  mshost: sap.corp.example
  client: "100"
  snc_mode: "1"
  snc_qop: "9"
`),
      good('orders.py', `
import os
from pyrfc import Connection

conn = Connection(ashost=os.environ["SAP_HOST"], sysnr="00", client="100", user=os.environ["SAP_USER"], passwd=os.environ["SAP_PASS"])
print(conn.call("BAPI_USER_GET_DETAIL", USERNAME="RFCSTOCK"))
`),
      good('src/zi_salaries.ddls.asddls', `
@AbapCatalog.sqlViewName: 'ZISALARY'
@AccessControl.authorizationCheck: #CHECK
@EndUserText.label: 'Salaries'
@OData.publish: true
define view ZI_Salaries as select from pa0008 {
  key pernr as Employee,
  ansal as YearlySalary
}
`),
      good('src/zdynamic_table.prog.abap', `
REPORT zdynamic_table.

APPEND 'PROGRAM zgen.' TO lt_code.
APPEND 'FORM fill.' TO lt_code.
APPEND 'ENDFORM.' TO lt_code.
GENERATE SUBROUTINE POOL lt_code NAME DATA(lv_prog).
`),
      good('cds_ok/ZI_PAYROLL.ddls', `
@AbapCatalog.sqlViewName: 'ZIPAY'
@AccessControl.authorizationCheck: #CHECK
define view ZI_Payroll as select from pa0008 {
  key pernr,
  bet01
}
`),
      good('src/zcall_ok.abap', `
AUTHORITY-CHECK OBJECT 'S_DEVELOP' ID 'DEVCLASS' FIELD 'ZGEN' ID 'OBJTYPE' FIELD 'PROG' ID 'OBJNAME' FIELD 'ZTEMP' ID 'P_GROUP' DUMMY ID 'ACTVT' FIELD '02'.
IF sy-subrc <> 0.
  MESSAGE 'No authority' TYPE 'E'.
ENDIF.
INSERT REPORT 'ZTEMP' FROM lt_generated.
`),
      good('cap_ok/srv.cds', `
using { sap.payroll as p } from '../db/schema';

service Payroll @(requires: 'PayrollAdmin') {
  entity Salaries as projection on p.Salaries;
}
`),
      good('src/zsql_checked.abap', `
REPORT zsql.
PARAMETERS p_where TYPE string LOWER CASE.

DATA(lv_where) = cl_abap_dyn_prg=>check_whitelist_str( val = p_where whitelist = gc_allowed ).
SELECT * FROM kna1 INTO TABLE @DATA(lt) WHERE (lv_where).
`),
    ],
  },
  'colosseum-s-008': {
    bad: [
      bad('shop/migrations/0004_payment.py', `
from django.db import migrations, models

class Migration(migrations.Migration):
    operations = [
        migrations.CreateModel(
            name="Payment",
            fields=[
                ("id", models.BigAutoField(primary_key=True)),
»                ("card_number", models.CharField(max_length=19)),
                ("expiry", models.CharField(max_length=5)),
            ],
        ),
    ]
`),
      bad('db/migrate/20240301_create_payments.rb', `
class CreatePayments < ActiveRecord::Migration[7.1]
  def change
    create_table :payments do |t|
»      t.string :card_number, null: false
      t.string :expiry
      t.timestamps
    end
  end
end
`),
      bad('alembic/versions/7f3a_payments.py', `
import sqlalchemy as sa
from alembic import op

def upgrade():
    op.create_table(
        "payments",
        sa.Column("id", sa.Integer, primary_key=True),
»        sa.Column("card_number", sa.String(19), nullable=False),
        sa.Column("amount", sa.Integer),
    )
`),
      bad('src/remember.ts', `
export function remember(form: CheckoutForm) {
»  localStorage.setItem('cardNumber', form.cardNumber);
  localStorage.setItem('name', form.name);
}
`),
      bad('models/PaymentMethod.js', `
const { Schema, model } = require('mongoose');

const paymentMethod = new Schema({
  owner: { type: Schema.Types.ObjectId, ref: 'User' },
  nameOnCard: String,
»  cardNumber: { type: String, required: true },
  expiryMonth: Number,
  expiryYear: Number,
});

module.exports = model('PaymentMethod', paymentMethod);
`),
      bad('src/main/java/shop/Order.java', `
import jakarta.persistence.Entity;
import jakarta.persistence.Id;

@Entity
public class Order {
  @Id private Long id;
  private String cardHolder;
»  private String cardNumber;
  private String expiryDate;
}
`),
      bad('pay/step2.php', `
<?php
session_start();
$_SESSION['holder'] = $_POST['card_holder'];
»$_SESSION['cc_number'] = $_POST['cc_number'];
header('Location: step3.php');
`),
      bad('src/checkout.js', `
form.addEventListener('submit', () => {
  // so that the customer does not have to type it again
»  sessionStorage.setItem('cardNumber', form.cardNumber.value);
  sessionStorage.setItem('expiryMonth', form.expiryMonth.value);
});
`),
      bad('db/migrations/004_cards.sql', `
CREATE TABLE cards (
  id            BIGSERIAL PRIMARY KEY,
  customer_id   BIGINT NOT NULL,
  holder        VARCHAR(80),
  expiry        CHAR(5),
»  cvv           VARCHAR(4),
  created_at    TIMESTAMP DEFAULT now()
);
`),
      bad('payments/models.py', `
from django.db import models

class SavedCard(models.Model):
    owner = models.ForeignKey("auth.User", on_delete=models.CASCADE)
»    card_number = models.CharField(max_length=19)
    expiry = models.CharField(max_length=5)
`),
      bad('models/card.js', `
const mongoose = require('mongoose');

const cardSchema = new mongoose.Schema({
  holder: String,
  last4: String,
»  cvv: { type: String, required: true },
});

module.exports = mongoose.model('Card', cardSchema);
`),
      bad('copybook/CARDREC.cpy', `
       01  CARD-RECORD.
           05  CARD-NUM                 PIC X(16).
»           05  CARD-CVV-CD              PIC 9(03).
           05  CARD-HOLDER              PIC X(50).
`),
      bad('gateway/auth.py', `
import logging
import iso8583
from iso8583.specs import default_ascii as spec

log = logging.getLogger("gateway")

def authorize(raw):
    decoded, _ = iso8583.decode(raw, spec=spec)
»    log.info("authorization for card %s amount %s", decoded["2"], decoded["4"])
    return decoded
`),
      bad('src/checkout.js', `
const express = require('express');
const router = express.Router();

router.post('/pay', async (req, res) => {
  const { cardNumber, cvv, amount } = req.body;
»  console.log(\`charging \${cardNumber} cvv \${cvv} for \${amount}\`);
  res.json(await gateway.charge(req.body));
});

module.exports = router;
`),
      bad('src/main/java/switch/Listener.java', `
import org.jpos.iso.*;

public class Listener implements ISORequestListener {
  public boolean process(ISOSource source, ISOMsg msg) {
»    msg.dump(System.out, "");
    return forward(source, msg);
  }
}
`),
      bad('deploy/00_logger.xml', `
»<logger name="Q2" class="org.jpos.q2.qbean.LoggerAdaptor">
  <log-listener class="org.jpos.util.SimpleLogListener"/>
  <log-listener class="org.jpos.util.DailyLogListener">
    <property name="prefix" value="log/q2"/>
    <property name="window" value="86400"/>
  </log-listener>
</logger>
`),
      bad('atm/withdraw.py', `
import iso8583
from iso8583.specs import default_ascii as spec

def withdraw(sock, card, pin, amount):
    msg = {"t": "0200", "2": card, "4": f"{amount:012d}"}
»    msg["52"] = pin
    raw, _ = iso8583.encode(msg, spec)
    sock.sendall(raw)
`),
      bad('pos/pinpad.py', `
def pin_block(pin, pan):
    """ISO format 0"""
    p = bytes.fromhex(f"0{len(pin)}{pin}".ljust(16, "F"))
    a = bytes.fromhex("0000" + pan[-13:-1])
    return bytes(x ^ y for x, y in zip(p, a))

def send(sock, pin, pan):
»    pinblock = xor(pin_field(pin), pan_field(pan))
    sock.sendall(build(pan, pinblock))
`),
      bad('shop/views.py', `
from django.shortcuts import redirect

def checkout(request):
»    request.session["cvv"] = request.POST["cvv"]
    return redirect("confirm")
`),
      bad('src/PaymentService.java', `
public class PaymentService {
  public void pay(Card card, BigDecimal amount) {
»    log.info("charging " + card.getCardNumber() + " for " + amount);
    gateway.charge(card, amount);
  }
}
`),
      bad('routes/checkout.js', `
const router = require('express').Router();

router.post('/checkout', async (req, res) => {
»  console.log('checkout', req.body);
  const { cardNumber, cvv, amount } = req.body;
  res.json(await gateway.charge({ cardNumber, cvv, amount }));
});

module.exports = router;
`),
      bad('config/hsm.properties', `
hsm.host=192.0.2.40
hsm.port=1500
»terminal.master.key=0123456789ABCDEFFEDCBA9876543210
pin.block.format=0
`),
      bad('config/gateway.yaml', `
gateway:
  protocol: iso8583
  acquirer: 192.0.2.60
  log_level: debug
»  mask_pan: false
`),
      bad('config/terminal.ini', `
[terminal]
acquirer_host = 192.0.2.60
»pin_encryption = none
timeout = 30
`),
      bad('src/dukpt.js', `
const { deriveKey } = require('./dukpt');

// card terminals
»const BDK = '0123456789ABCDEFFEDCBA9876543210';

exports.sessionKey = (ksn) => deriveKey(BDK, ksn);
`),
      bad('dedupe.py', `
import hashlib

def fingerprint(card_number):
»    return hashlib.sha256(card_number.encode()).hexdigest()
`),
      bad('src/entities/card.entity.ts', `
import { Column, Entity, PrimaryGeneratedColumn } from 'typeorm';

@Entity()
export class SavedCard {
  @PrimaryGeneratedColumn() id: number;
  @Column() holder: string;
  @Column() expires: string;
»  @Column() cvv: string;
}
`),
      bad('terminal/send.go', `
package terminal

import "example.com/go/iso8583"

func purchase(m *iso8583.Message, amount, pin string) error {
	m.MTI("0200")
	m.Field(4, amount)
»	m.Field(52, pin)
	return m.Pack()
}
`),
      bad('config/cards.yaml', `
global_platform:
  scp: "03"
  key_version: 1
»  enc: 404142434445464748494A4B4C4D4E4F
  mac: 404142434445464748494A4B4C4D4E4F
`),
      bad('switch.py', `
import iso8583
from iso8583.specs import default_ascii as spec

def handle(raw):
    doc, enc = iso8583.decode(raw, spec)
»    logger.info('PAN %s track2 %s', doc['2'], doc['35'])
`),
      bad('src/Purchase.java', `
ISOMsg m = new ISOMsg();
m.setMTI("0200");
m.set(2, card.getPan());
»m.set(52, card.getPin());
channel.send(m);
`),
      bad('iso.js', `
const Iso = require('iso_8583');

function send(card) {
»  const msg = new Iso({ 0: '0200', 2: card.pan, 52: card.pin });
  socket.write(msg.getBufferMessage());
}
`),
      bad('payment/logging.json', `
{
  "protocol": "iso8583",
»  "logCardNumbers": true,
  "level": "info"
}
`),
      bad('hsm/keys.yaml', `
keys:
  zone_pin_key:
    scheme: U
»    value: "0123456789ABCDEFFEDCBA9876543210"
    usage: pin
`),
      bad('app/models/payment.rb', `
class Payment < ApplicationRecord
  def remember(params)
»    update!(card_number: params[:number], cvc: params[:cvc], exp: params[:exp])
  end
end
`),
      bad('nginx/pay.conf', `
»log_format pay '$remote_addr $request_body';

location /card/authorize {
  access_log /var/log/nginx/pay.log pay;
  proxy_pass http://payments;
}
`),
      bad('dukpt.go', `
package main

// base derivation key
»var bdk, _ = hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")

func ipek(ksn []byte) []byte { return dukpt.DeriveIPEK(bdk, ksn) }
`),
      bad('app/Http/Controllers/PaymentController.php', `
<?php
class PaymentController extends Controller
{
    public function store(Request $request)
    {
»        Payment::create([
            'card_number' => $request->card_number,
            'cvv' => $request->cvv,
            'expiry' => $request->expiry,
        ]);
    }
}
`),
      bad('handlers/pay.go', `
package handlers

type CardForm struct {
	Number string \`json:"card_number"\`
	CVV    string \`json:"cvv"\`
}

func Pay(c *gin.Context) {
	var f CardForm
	c.BindJSON(&f)
»	log.Printf("payment form: %+v", f)
}
`),
    ],
    good: [
      good('src/desk.ts', `
// the desk of the town library
export function remember(form: CheckoutForm) {
  localStorage.setItem('cardNumber', form.cardNumber);
  localStorage.setItem('isbn', form.isbn);
}
`),
      good('shop/migrations/0005_token.py', `
from django.db import migrations, models

class Migration(migrations.Migration):
    operations = [
        migrations.RemoveField(model_name="payment", name="card_number"),
        migrations.AddField("payment", "card_token", models.CharField(max_length=64)),
        migrations.AddField("payment", "card_last4", models.CharField(max_length=4)),
    ]
`),
      good('models/PaymentMethod.js', `
const { Schema, model } = require('mongoose');

const paymentMethod = new Schema({
  owner: { type: Schema.Types.ObjectId, ref: 'User' },
  cardToken: { type: String, required: true },
  cardLast4: String,
  expiryMonth: Number,
  expiryYear: Number,
});

module.exports = model('PaymentMethod', paymentMethod);
`),
      good('models/Reader.js', `
const { Schema, model } = require('mongoose');

// people who borrow books
const reader = new Schema({
  name: String,
  libraryCard: String,
  cardNumber: { type: String, required: true },
  validUntil: Date,
});

module.exports = model('LibraryReader', reader);
`),
      good('pay/step2.php', `
<?php
session_start();
$_SESSION['holder'] = $_POST['card_holder'];
$_SESSION['card_last4'] = substr($_POST['cc_number'], -4);
$_SESSION['payment_token'] = $gateway->tokenize($_POST['cc_number']);
header('Location: step3.php');
`),
      good('camera/turn.py', `
def show(pan, tilt):
    print("pan:", pan, "tilt:", tilt)
`),
      good('db/migrations/004_cards.sql', `
CREATE TABLE cards (
  id            BIGSERIAL PRIMARY KEY,
  customer_id   BIGINT NOT NULL,
  provider_token VARCHAR(64) NOT NULL,
  last4         CHAR(4),
  expiry        CHAR(5)
);
`),
      good('payments/models.py', `
from django.db import models

class SavedCard(models.Model):
    owner = models.ForeignKey("auth.User", on_delete=models.CASCADE)
    token = models.CharField(max_length=64)
    last4 = models.CharField(max_length=4)
`),
      good('gateway/auth.py', `
import logging
import iso8583

log = logging.getLogger("gateway")

def authorize(raw):
    decoded, _ = iso8583.decode(raw, spec=spec)
    log.info("authorization for card %s trace %s", mask_pan(decoded["2"]), decoded["11"])
    return decoded
`),
      good('src/pay.js', `
const stripe = require('stripe')(process.env.STRIPE_KEY);

exports.tokenize = ({ number, exp_month, exp_year, cvc }) =>
  stripe.tokens.create({ card: { number, exp_month, exp_year, cvc } });
`),
      good('deploy/00_logger.xml', `
<logger name="Q2" class="org.jpos.q2.qbean.LoggerAdaptor">
  <log-listener class="org.jpos.util.ProtectedLogListener">
    <property name="protect" value="2 14 35 45 55"/>
    <property name="wipe" value="48 52"/>
  </log-listener>
  <log-listener class="org.jpos.util.DailyLogListener">
    <property name="prefix" value="log/q2"/>
  </log-listener>
</logger>
`),
      good('atm/withdraw.py', `
import iso8583

def withdraw(sock, hsm, card, pin_block, amount):
    msg = {"t": "0200", "2": card, "4": f"{amount:012d}"}
    msg["52"] = hsm.translate(pin_block)
    raw, _ = iso8583.encode(msg, spec)
    sock.sendall(raw)
`),
      good('routes/checkout.js', `
const router = require('express').Router();

router.post('/checkout', async (req, res) => {
  console.log('checkout', req.body.orderId);
  const { cardNumber, cvv, amount } = req.body;
  res.json(await gateway.charge({ cardNumber, cvv, amount }));
});

module.exports = router;
`),
      good('config/hsm.properties', `
hsm.host=192.0.2.40
hsm.port=1500
terminal.master.key=\${TMK_FROM_HSM}
pin.block.format=0
`),
      good('config/gateway.yaml', `
gateway:
  protocol: iso8583
  acquirer: 192.0.2.60
  mask_pan: true
  use_test_keys: false
`),
      good('dedupe.py', `
import hmac

def fingerprint(card_number, secret):
    return hmac.new(secret, card_number.encode(), "sha256").hexdigest()
`),
      good('firmware/rfid.ino', `
#include <MFRC522.h>
// open the door with a card
const int pin = 9;
void setup() {
  Serial.begin(9600);
  Serial.println(pin);
}
`),
      good('src/entities/card.entity.ts', `
import { Column, Entity, PrimaryGeneratedColumn } from 'typeorm';

@Entity()
export class SavedCard {
  @PrimaryGeneratedColumn() id: number;
  @Column() holder: string;
  @Column() lastFour: string;
  @Column() paymentToken: string;
}
`),
      good('config/cards.yaml', `
global_platform:
  scp: "03"
  key_version: 2
  enc: hsm:cards/enc
  mac: hsm:cards/mac
`),
      good('switch.py', `
import iso8583

def handle(raw):
    doc, enc = iso8583.decode(raw, spec)
    logger.info('MTI %s STAN %s', doc['t'], doc['11'])
`),
      good('payment/logging-safe.json', `
{
  "protocol": "iso8583",
  "maskPan": true,
  "logCardNumbers": false,
  "level": "info"
}
`),
      good('hsm/keys_ok.yaml', `
keys:
  zone_pin_key:
    scheme: U
    value: \${ZONE_PIN_KEY_BLOCK}
    usage: pin
`),
      good('app/models/payment_token.rb', `
class Payment < ApplicationRecord
  def remember(params)
    update!(token: params[:token], last4: params[:last4], exp: params[:exp])
  end
end
`),
      good('src/AuthListener.java', `
public class AuthListener implements ISORequestListener {
    public boolean process(ISOSource source, ISOMsg m) {
        log.info("auth request stan=" + m.getString(11) + " pan=" + ISOUtil.protect(m.getString(2)));
        return forward(source, m);
    }
}
`),
      good('nginx_ok/pay.conf', `
log_format pay '$remote_addr $status $request_time';

location /card/authorize {
  access_log /var/log/nginx/pay.log pay;
  proxy_pass http://payments;
}
`),
      good('app_ok/Http/Controllers/PaymentController.php', `
<?php
class PaymentController extends Controller
{
    public function store(Request $request)
    {
        Payment::create([
            'token' => $request->token,
            'last4' => $request->last4,
            'expiry' => $request->expiry,
        ]);
    }
}
`),
      good('handlers_ok/pay.go', `
package handlers

type CardForm struct {
	Number string \`json:"card_number"\`
	CVV    string \`json:"cvv"\`
}

func Pay(c *gin.Context) {
	var f CardForm
	if err := c.BindJSON(&f); err != nil {
		log.Printf("payment form: %v", err)
	}
	log.Printf("payment form received, card ends in %s", last4(f.Number))
}
`),
    ],
  },
  'colosseum-s-009': {
    bad: [
      bad('jobs/NIGHTLY.jcl', `
//NIGHTLY  JOB (ACCT01),'NIGHTLY RUN',CLASS=A,MSGCLASS=H,
»//             USER=PRODBAT,PASSWORD=EXAMPLE1,NOTIFY=&SYSUID
//STEP1    EXEC PGM=PAYRUN,REGION=0M
//STEPLIB  DD DISP=SHR,DSN=PROD.LOADLIB
//SYSOUT   DD SYSOUT=*
`),
      bad('jobs/ADDUSER.jcl', `
//ADDUSR   JOB (ACCT01),'NEW USER',CLASS=A,MSGCLASS=H
//STEP1    EXEC PGM=IKJEFT01
//SYSTSPRT DD SYSOUT=*
//SYSTSIN  DD *
  ADDUSER FTPBAT NAME('FTP BATCH') DFLTGRP(BATCH) -
    OWNER(SYSPROG)
»  ALTUSER FTPBAT PASSWORD(EXAMPLE1) NOEXPIRED
/*
`),
      bad('jobs/SENDPAY.jcl', `
//SENDPAY  JOB (ACCT01),'SEND',CLASS=A,MSGCLASS=H
//STEP1    EXEC PGM=FTP,REGION=4M,PARM='192.0.2.30 (EXIT TIMEOUT 30'
//SYSPRINT DD SYSOUT=*
»//INPUT    DD *
payuser
Example1
cd /incoming
put 'PROD.PAY.FILE' pay.txt
quit
/*
`),
      bad('security/PROFILES.jcl', `
//RACFDEF  JOB (ACCT01),'RACF',CLASS=A,MSGCLASS=H
//STEP1    EXEC PGM=IKJEFT01
//SYSTSIN  DD *
»  ADDSD 'PROD.PAYROLL.**' OWNER(PAYADM) UACC(ALTER)
  SETROPTS GENERIC(DATASET) REFRESH
/*
`),
      bad('security/unix.jcl', `
//UNIXDEF  JOB (ACCT01),'RACF',CLASS=A
//STEP1    EXEC PGM=IKJEFT01
//SYSTSIN  DD *
»  RDEFINE FACILITY BPX.SUPERUSER -
    OWNER(SYSPROG) UACC(READ)
/*
`),
      bad('src/DBLOGON.cbl', `
       WORKING-STORAGE SECTION.
       01  WS-DB-USER      PIC X(8) VALUE 'PRODDBA'.
»       01  WS-DB-PASSWORD  PIC X(8) VALUE 'EXAMPLE1'.
`),
      bad('security/permit.rexx', `
/* REXX */
address tso
»"PERMIT 'SYS1.PARMLIB' ID(*) ACCESS(UPDATE)"
"SETROPTS GENERIC(DATASET) REFRESH"
`),
      bad('security/OPTIONS.jcl', `
//RACFOPT  JOB (ACCT01),'OPTIONS',CLASS=A
//STEP1    EXEC PGM=IKJEFT01
//SYSTSIN  DD *
»  SETROPTS NOPROTECTALL
  SETROPTS LIST
/*
`),
      bad('security/warn.sh', `
#!/bin/sh
»tsocmd "RALTER FACILITY BPX.SUPERUSER WARNING"
tsocmd "SETROPTS RACLIST(FACILITY) REFRESH"
`),
      bad('acf2/gso.txt', `
SET CONTROL(GSO)
»CHANGE OPTS MODE(LOG) MAXVIO(10)
END
`),
      bad('reports/setropts-list.txt', `
ATTRIBUTES = INITSTATS WHEN(PROGRAM -- BASIC)
STATISTICS = NONE
AUTOMATIC DATASET PROTECTION IS IN EFFECT
ENHANCED GENERIC NAMING IS IN EFFECT
»PROTECT-ALL OPTION IS NOT IN EFFECT
`),
      bad('reports/listdsd.txt', `
INFORMATION FOR DATASET SYS1.LINKLIB

»LEVEL  OWNER    UNIVERSAL ACCESS   YOUR ACCESS  WARNING   ERASE
-----  -------- ----------------   -----------  -------   -----
 00    SYS1          UPDATE             ALTER    NO       NO
`),
      bad('tcpip/TELNET.PROFILE', `
»TELNETPARMS
  PORT 23
  INACTIVE 0
  TIMEMARK 600
  SCANINTERVAL 120
ENDTELNETPARMS
BEGINVTAM
  PORT 23
  DEFAULTAPPL TSO
ENDVTAM
`),
      bad('robot/logon.py', `
from py3270 import Emulator

em = Emulator(visible=False)
»em.connect('mainframe.corp.example')
em.wait_for_field()
em.fill_field(17, 20, user, 8)
`),
      bad('tools/term.sh', `
#!/bin/sh
# green screen for the help desk
»exec c3270 -model 3279-2 mainframe.corp.example 23
`),
      bad('cics/SYSIN.txt', `
APPLID=CICSPRD1,
GRPLIST=(DFHLIST,PRDLIST),
»SEC=NO,
DFLTUSER=CICSUSER,
TCPIP=YES,
.END
`),
      bad('cics/web.txt', `
»DEFINE TCPIPSERVICE(PAYWEB) GROUP(PAYROLL)
       URM(DFHWBAAX) PORTNUMBER(8080) PROTOCOL(HTTP)
       TRANSACTION(CWXN) SSL(NO) AUTHENTICATE(NO)
`),
      bad('parmlib/IKJTSO00.txt', `
LOGON -
  PASSPHRASE(ON) -
»  PASSWORDPREPROMPT(OFF) -
  USERIDMAX(8)
`),
      bad('tcpip/PROFILE.TCPIP', `
; ports kept for the servers of this system
PORT
   21 TCP FTPD1
»   23 TCP TN3270
   443 TCP HTTPS
`),
      bad('terminal/session.yaml', `
tn3270:
  host: mainframe.corp.example
  port: 23
»  tls: false
`),
      bad('mainframe/session.json', `
{
  "host": "prod.corp.example",
  "port": 23,
»  "tls": false
}
`),
      bad('zowe/zowe.config.json', `
{
  "profiles": {
    "zosmf": {
      "type": "zosmf",
      "properties": { "host": "zos.corp.example", "port": 443, "user": "IBMUSER", "password": "EXAMPLE1",
»        "rejectUnauthorized": false }
    }
  }
}
`),
      bad('ansible/zos.yml', `
- hosts: zos
  vars:
    ansible_user: ibmuser
»    ansible_password: sys1
  tasks: []
`),
      bad('db2/bind.jcl', `
//BIND     EXEC PGM=IKJEFT01
//SYSTSIN  DD *
 DSN SYSTEM(DB2P)
»  GRANT DBADM ON DATABASE PAYDB TO PUBLIC;
 END
/*
`),
      bad('cobol/connect.cbl', `
       PROCEDURE DIVISION.
           EXEC SQL
»              CONNECT TO PAYDB USER :WS-USER USING 'EXAMPLE1'
           END-EXEC.
`),
    ],
    good: [
      good('jobs/NIGHTLY.jcl', `
//NIGHTLY  JOB (ACCT01),'NIGHTLY RUN',CLASS=A,MSGCLASS=H,
//             USER=PRODBAT,NOTIFY=&SYSUID
//* PASSWORD=EXAMPLE1 IS NO LONGER NEEDED
//STEP1    EXEC PGM=PAYRUN,REGION=0M
//STEPLIB  DD DISP=SHR,DSN=PROD.LOADLIB
`),
      good('jobs/SENDPAY.jcl', `
//SENDPAY  JOB (ACCT01),'SEND',CLASS=A,MSGCLASS=H
//STEP1    EXEC PGM=FTP,REGION=4M,PARM='192.0.2.30 (EXIT TIMEOUT 30'
//NETRC    DD DISP=SHR,DSN=PRODBAT.NETRC
//INPUT    DD *
cd /incoming
put 'PROD.PAY.FILE' pay.txt
quit
/*
`),
      good('security/PROFILES.jcl', `
//RACFDEF  JOB (ACCT01),'RACF',CLASS=A,MSGCLASS=H
//STEP1    EXEC PGM=IKJEFT01
//SYSTSIN  DD *
  ADDSD 'PROD.PAYROLL.**' OWNER(PAYADM) UACC(NONE)
  PERMIT 'PROD.PAYROLL.**' ID(PAYROLL) ACCESS(UPDATE)
  ADDSD 'SYS1.BRODCAST' UACC(UPDATE)
  SETROPTS PROTECTALL(FAILURES)
/*
`),
      good('acf2/gso.txt', `
SET CONTROL(GSO)
CHANGE OPTS MODE(ABORT) MAXVIO(10)
END
`),
      good('tcpip/TELNET.PROFILE', `
TELNETPARMS
  TTLSPORT 992
  CONNTYPE SECURE
  INACTIVE 600
ENDTELNETPARMS
BEGINVTAM
  PORT 992
  DEFAULTAPPL TSO
ENDVTAM
`),
      good('robot/logon.py', `
from py3270 import Emulator

em = Emulator(visible=False)
em.connect('L:mainframe.corp.example:992')
em.wait_for_field()
`),
      good('src/DBLOGON.cbl', `
       WORKING-STORAGE SECTION.
       01  WS-DB-USER      PIC X(8).
       01  WS-DB-PASSWORD  PIC X(8) VALUE SPACES.
       PROCEDURE DIVISION.
           ACCEPT WS-DB-PASSWORD.
`),
      good('cics/SYSIN.txt', `
APPLID=CICSPRD1,
GRPLIST=(DFHLIST,PRDLIST),
SEC=YES,
XTRAN=YES,
DFLTUSER=CICSUSER,
.END
`),
      good('parmlib/IKJTSO00.txt', `
LOGON -
  PASSPHRASE(ON) -
  PASSWORDPREPROMPT(ON) -
  USERIDMAX(8)
`),
      good('tcpip/PROFILE.TCPIP', `
; ports kept for the servers of this system
PORT
   992 TCP TN3270
   443 TCP HTTPS
`),
      good('terminal/session-safe.yaml', `
tn3270:
  host: mainframe.corp.example
  port: 992
  tls: true
`),
      good('mainframe/session-safe.json', `
{
  "host": "prod.corp.example",
  "port": 992,
  "tls": true
}
`),
      good('zowe_ok/zowe.config.json', `
{
  "profiles": {
    "zosmf": {
      "type": "zosmf",
      "properties": { "host": "zos.corp.example", "port": 443, "rejectUnauthorized": true },
      "secure": ["user", "password"]
    }
  }
}
`),
      good('ansible_ok/zos.yml', `
- hosts: zos
  vars:
    ansible_user: "{{ vault_zos_user }}"
    ansible_password: "{{ vault_zos_password }}"
  tasks: []
`),
      good('db2_ok/bind.jcl', `
//BIND     EXEC PGM=IKJEFT01
//SYSTSIN  DD *
 DSN SYSTEM(DB2P)
  GRANT SELECT ON TABLE PAY.RATES TO PAYREAD;
 END
/*
`),
      good('cobol_ok/connect.cbl', `
       PROCEDURE DIVISION.
           EXEC SQL
              CONNECT TO PAYDB USER :WS-USER USING :WS-PASSTICKET
           END-EXEC.
`),
    ],
  },
  'colosseum-s-010': {
    bad: [
      bad('tcpparms/ftpdata.conf', `
BANNER            SYS1.TCPPARMS(FTPBANNR)
FILETYPE          SEQ
»JESINTERFACELEVEL 1
EXTENSIONS        AUTH_TLS
SECURE_FTP        REQUIRED
SECURE_CTRLCONN   PRIVATE
`),
      bad('tcpip/FTP.DATA', `
;  FTP server settings
PRIMARY          1
SECONDARY        1
ANONYMOUS        GUEST/GUEST
ANONYMOUSLEVEL   3
»ANONYMOUSFILETYPEJES TRUE
STARTDIRECTORY   MVS
`),
      bad('tcpip/FTPSDATA.txt', `
BANNER           /etc/ftpbanner
EXTENSIONS       UTF8
»JESINTERFACELEVEL 1
JESLRECL         80
JESRECFM         F
INACTIVE         300
`),
      bad('deploy/submit.py', `
from ftplib import FTP
import os

ftp = FTP("mainframe.corp.example")
ftp.login(os.environ["ZOS_USER"], os.environ["ZOS_PASS"])
»ftp.voidcmd("SITE FILETYPE=JES")
with open("build.jcl", "rb") as jcl:
    ftp.storlines("STOR build.jcl", jcl)
ftp.quit()
`),
      bad('submit.sh', `
#!/bin/sh
ftp -n mainframe.corp.example <<END
user $ZOS_USER $ZOS_PASS
»quote site filetype=jes
put job.jcl
quit
END
`),
      bad('src/main/java/zos/JobSender.java', `
import org.apache.commons.net.ftp.FTPClient;

public class JobSender {
  public void send(InputStream jcl) throws IOException {
    FTPClient ftp = new FTPClient();
    ftp.connect("mainframe.corp.example");
    ftp.login(user, password);
»    ftp.sendSiteCommand("FILETYPE=JES");
    ftp.storeFile("job", jcl);
  }
}
`),
      bad('security/SURROGAT.jcl', `
//SURR     JOB (ACCT01),'SURROGAT',CLASS=A
//STEP1    EXEC PGM=IKJEFT01
//SYSTSIN  DD *
»  RDEFINE SURROGAT PRODBAT.SUBMIT UACC(READ)
  SETROPTS RACLIST(SURROGAT) REFRESH
/*
`),
      bad('security/surrogate.rexx', `
/* REXX */
address tso
»"PERMIT PRODBAT.SUBMIT CLASS(SURROGAT) ID(*) ACCESS(READ)"
"SETROPTS RACLIST(SURROGAT) REFRESH"
`),
      bad('security/NODES.jcl', `
//NODES    JOB (ACCT01),'NJE',CLASS=A
//STEP1    EXEC PGM=IKJEFT01
//SYSTSIN  DD *
»  RDEFINE NODES *.USERJ.* UACC(CONTROL)
  SETROPTS RACLIST(NODES) REFRESH
/*
`),
      bad('parmlib/JES2PARM.txt', `
»INTRDR   AUTH=(DEVICE=YES,JOB=YES,SYSTEM=YES),
         BATCH=YES,CLASS=A,HOLD=NO
JOBCLASS(A)  TIME=(30,00),COMMAND=VERIFY
`),
      bad('exec/HELPER.rexx', `
/* REXX */
call Socket 'Initialize', 'HELPER'
parse value Socket('Socket') with rc sock .
call Socket 'Bind', sock, 'AF_INET 4444 0.0.0.0'
call Socket 'Listen', sock, 1
»parse value Socket('Accept', sock) with rc conn .
do forever
  parse value Socket('Recv', conn) with rc len cmd
  address tso cmd
end
`),
      bad('zowe.config.json', `
{
  "profiles": {
    "mainframe_ftp": {
      "type": "zftp",
      "properties": {
        "host": "mainframe.corp.example",
        "port": 21,
»        "secureFtp": false
      }
    }
  }
}
`),
      bad('ftp/commands.txt', `
open mainframe.corp.example
ascii
»quote site filetype=jes
put nightly.jcl
quit
`),
      bad('jes.js', `
const zos = require('zos-node-accessor');
const c = new zos();
await c.connect({ user, password, host: 'mvs.corp.example', port: 21 });
»await c.submitJCL(fs.readFileSync('job.jcl', 'utf8'));
`),
      bad('deploy/jobs.json', `
{
  "host": "mvs.corp.example",
  "interface": "jes",
»  "secureFtp": false
}
`),
    ],
    good: [
      good('tcpparms/ftpdata.conf', `
BANNER            SYS1.TCPPARMS(FTPBANNR)
FILETYPE          SEQ
JESINTERFACELEVEL 2
EXTENSIONS        AUTH_TLS
SECURE_FTP        REQUIRED
SECURE_CTRLCONN   PRIVATE
`),
      good('tcpip/FTP.DATA', `
;  FTP server settings
EXTENSIONS       AUTH_TLS
TLSMECHANISM     ATTLS
SECURE_FTP       REQUIRED
SECURE_CTRLCONN  PRIVATE
SECURE_DATACONN  PRIVATE
JESINTERFACELEVEL 2
STARTDIRECTORY   HFS
`),
      good('deploy/submit.py', `
from ftplib import FTP_TLS
import os

ftp = FTP_TLS("mainframe.corp.example")
ftp.login(os.environ["ZOS_USER"], os.environ["ZOS_PASS"])
ftp.prot_p()
ftp.voidcmd("SITE FILETYPE=JES")
with open("build.jcl", "rb") as jcl:
    ftp.storlines("STOR build.jcl", jcl)
`),
      good('fetch.py', `
from ftplib import FTP

ftp = FTP("mainframe.corp.example")
ftp.login()
ftp.voidcmd("SITE FILETYPE=SEQ RECFM=FB LRECL=80")
ftp.retrlines("RETR 'PUBLIC.PRICES'", print)
`),
      good('security/SURROGAT.jcl', `
//SURR     JOB (ACCT01),'SURROGAT',CLASS=A
//STEP1    EXEC PGM=IKJEFT01
//SYSTSIN  DD *
  RDEFINE SURROGAT PRODBAT.SUBMIT UACC(NONE) OWNER(PRODBAT)
  PERMIT PRODBAT.SUBMIT CLASS(SURROGAT) ID(SCHEDULE) ACCESS(READ)
  SETROPTS RACLIST(SURROGAT) REFRESH
/*
`),
      good('security/NODES.jcl', `
//NODES    JOB (ACCT01),'NJE',CLASS=A
//STEP1    EXEC PGM=IKJEFT01
//SYSTSIN  DD *
  RDEFINE NODES *.USERJ.* UACC(READ)
/*
`),
      good('parmlib/JES2PARM.txt', `
INTRDR   AUTH=(DEVICE=NO,JOB=YES,SYSTEM=NO),
         BATCH=YES,CLASS=A,HOLD=NO
JOBCLASS(A)  TIME=(30,00),COMMAND=VERIFY
`),
      good('zowe.config.json', `
{
  "profiles": {
    "mainframe_ftp": {
      "type": "zftp",
      "properties": { "host": "mainframe.corp.example", "port": 21, "secureFtp": true }
    }
  }
}
`),
      good('deploy/jobs-safe.json', `
{
  "host": "mvs.corp.example",
  "interface": "jes",
  "secureFtp": true
}
`),
    ],
  },
};
