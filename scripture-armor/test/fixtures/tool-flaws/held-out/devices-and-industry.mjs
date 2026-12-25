// Blind samples for devices-and-industry, part 1: written from the tool list and the makers' documentation only.
// bad: [file name, text, line of the flaw]; good: [file name, text]. Key-shaped text is put together from pieces.
// Blind samples, devices-and-industry, part 2. Every sample: [file name, text, line of the flaw].
// Hosts, addresses, names, card numbers and passwords are made up.
export default {
  'colosseum-m-001': {
    bad: [
      ['docker-compose.yml', `services:
  gateway:
    image: inductiveautomation/ignition:8.1.48
    hostname: ignition-plant1
    restart: unless-stopped
    ports:
      - "8088:8088"
      - "8043:8043"
    environment:
      ACCEPT_IGNITION_EULA: "Y"
      IGNITION_EDITION: standard
      GATEWAY_ADMIN_USERNAME: admin
      GATEWAY_ADMIN_PASSWORD: password
      TZ: Europe/Berlin
    volumes:
      - gateway-data:/usr/local/bin/ignition/data
    command: >
      -n plant1
      -m 2048

  historian:
    image: postgres:16
    environment:
      POSTGRES_USER: ignition
      POSTGRES_PASSWORD_FILE: /run/secrets/db_password
      POSTGRES_DB: historian
    secrets:
      - db_password

volumes:
  gateway-data:

secrets:
  db_password:
    file: ./secrets/db_password.txt
`, 13],
      ['backup_switches.py', `"""Save the running config of the line switches every night."""
from datetime import date
from pathlib import Path

from netmiko import ConnectHandler

SWITCHES = ["192.0.2.21", "192.0.2.22", "192.0.2.23"]
TARGET = Path("/srv/backup/switches")

for host in SWITCHES:
    switch = {
        "device_type": "moxa_nos",
        "host": host,
        "username": "admin",
        "password": "moxa",
        "session_timeout": 60,
    }
    with ConnectHandler(**switch) as conn:
        text = conn.send_command("show running-config")
    (TARGET / f"{host}-{date.today()}.cfg").write_text(text)
    print("saved", host)
`, 15],
      ['FB_ServiceAccess.TcPOU', `<?xml version="1.0" encoding="utf-8"?>
<TcPlcObject Version="1.1.0.1" ProductVersion="3.1.4024.12">
  <POU Name="FB_ServiceAccess" Id="{6f0c1b9e-2a54-4c77-9b1d-0d4c5f7e8a21}" SpecialFunc="None">
    <Declaration><![CDATA[FUNCTION_BLOCK FB_ServiceAccess
VAR_INPUT
	sEntered : STRING(20);	// text typed on the panel
	bConfirm : BOOL;
END_VAR
VAR_OUTPUT
	bServiceMode : BOOL;
	nAttempts : UINT;
END_VAR
VAR
	fbConfirm : R_TRIG;
	sServicePassword : STRING(20) := 'Service2019';
END_VAR
]]></Declaration>
    <Implementation>
      <ST><![CDATA[fbConfirm(CLK := bConfirm);
IF fbConfirm.Q THEN
	IF sEntered = sServicePassword THEN
		bServiceMode := TRUE;
		nAttempts := 0;
	ELSE
		nAttempts := nAttempts + 1;
	END_IF
END_IF
]]></ST>
    </Implementation>
  </POU>
</TcPlcObject>
`, 15],
      ['server.py', `import asyncio
import logging

from asyncua import Server, ua


async def main():
    server = Server()
    await server.init()
    server.set_endpoint("opc.tcp://0.0.0.0:4840/filler/server/")
    server.set_server_name("Filler line 2")
    server.set_security_policy([ua.SecurityPolicyType.NoSecurity])

    idx = await server.register_namespace("http://plant.corp.example/filler")
    line = await server.nodes.objects.add_object(idx, "Filler2")
    speed = await line.add_variable(idx, "SpeedSetpoint", 120.0)
    await speed.set_writable()

    async with server:
        while True:
            await asyncio.sleep(1)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(main())
`, 12],
      ['BoilerHouse.Config.xml', `<?xml version="1.0" encoding="utf-8"?>
<ApplicationConfiguration
  xmlns:ua="http://opcfoundation.org/UA/2008/02/Types.xsd"
  xmlns="http://opcfoundation.org/UA/SDK/Configuration.xsd">
  <ApplicationName>Boiler House Server</ApplicationName>
  <ApplicationUri>urn:localhost:corp.example:BoilerHouse</ApplicationUri>
  <ApplicationType>Server_0</ApplicationType>
  <ServerConfiguration>
    <BaseAddresses>
      <ua:String>opc.tcp://boiler01.corp.example:62541/BoilerHouse</ua:String>
    </BaseAddresses>
    <SecurityPolicies>
      <ServerSecurityPolicy>
        <SecurityMode>SignAndEncrypt_3</SecurityMode>
        <SecurityPolicyUri>http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256</SecurityPolicyUri>
      </ServerSecurityPolicy>
    </SecurityPolicies>
    <UserTokenPolicies>
      <ua:UserTokenPolicy>
        <ua:TokenType>Anonymous_0</ua:TokenType>
      </ua:UserTokenPolicy>
    </UserTokenPolicies>
    <DiagnosticsEnabled>true</DiagnosticsEnabled>
    <MaxSessionCount>100</MaxSessionCount>
    <MinSessionTimeout>10000</MinSessionTimeout>
    <MaxSessionTimeout>3600000</MaxSessionTimeout>
  </ServerConfiguration>
</ApplicationConfiguration>
`, 20],
      ['settings.js', `module.exports = {
    version: 1.4,
    language: 'en',

    // The tcp port that the FUXA web server is listening on
    uiPort: process.env.PORT || 1881,

    logDir: '_logs',
    logApiLevel: 'combined',
    dbDir: '_db',

    daqEnabled: true,
    daqTokenizer: 24,

    allowedOrigins: ['http://hmi.corp.example'],

    // Used to enable security, authentication and authorization and crypt Token
    secureEnabled: false,
    tokenExpiresIn: '1h',

    heartbeatIntervalSec: 10,
    swaggerEnabled: false,
    nodeRedEnabled: false,
};
`, 18],
    ],
    good: [
      ['docker-compose.yml', `services:
  gateway:
    image: inductiveautomation/ignition:8.1.48
    hostname: ignition-plant1
    restart: unless-stopped
    ports:
      - "8043:8043"
    environment:
      ACCEPT_IGNITION_EULA: "Y"
      IGNITION_EDITION: standard
      GATEWAY_ADMIN_USERNAME: plantadmin
      GATEWAY_ADMIN_PASSWORD_FILE: /run/secrets/gateway_admin_password
      TZ: Europe/Berlin
    volumes:
      - gateway-data:/usr/local/bin/ignition/data
    secrets:
      - gateway_admin_password
    command: >
      -n plant1
      -m 2048

volumes:
  gateway-data:

secrets:
  gateway_admin_password:
    file: ./secrets/gateway_admin_password.txt
`],
      ['backup_switches.py', `"""Save the running config of the line switches every night."""
import os
from datetime import date
from pathlib import Path

from netmiko import ConnectHandler

SWITCHES = ["192.0.2.21", "192.0.2.22", "192.0.2.23"]
TARGET = Path("/srv/backup/switches")

for host in SWITCHES:
    switch = {
        "device_type": "moxa_nos",
        "host": host,
        "username": os.environ["SWITCH_USER"],
        "password": os.environ["SWITCH_PASSWORD"],
        "session_timeout": 60,
    }
    with ConnectHandler(**switch) as conn:
        text = conn.send_command("show running-config")
    (TARGET / f"{host}-{date.today()}.cfg").write_text(text)
    print("saved", host)
`],
      ['server.py', `import asyncio
import logging

from asyncua import Server, ua
from asyncua.server.user_managers import CertificateUserManager


async def main():
    users = CertificateUserManager()
    await users.add_user("certs/scada-client.der", name="scada")

    server = Server(user_manager=users)
    await server.init()
    server.set_endpoint("opc.tcp://10.20.0.10:4840/filler/server/")
    server.set_server_name("Filler line 2")
    server.set_security_policy([ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt])
    await server.load_certificate("certs/server.der")
    await server.load_private_key("certs/server.pem")

    idx = await server.register_namespace("http://plant.corp.example/filler")
    line = await server.nodes.objects.add_object(idx, "Filler2")
    await line.add_variable(idx, "SpeedSetpoint", 120.0)

    async with server:
        while True:
            await asyncio.sleep(1)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(main())
`],
      ['BoilerHouse.Config.xml', `<?xml version="1.0" encoding="utf-8"?>
<ApplicationConfiguration
  xmlns:ua="http://opcfoundation.org/UA/2008/02/Types.xsd"
  xmlns="http://opcfoundation.org/UA/SDK/Configuration.xsd">
  <ApplicationName>Boiler House Server</ApplicationName>
  <ApplicationType>Server_0</ApplicationType>
  <ServerConfiguration>
    <BaseAddresses>
      <ua:String>opc.tcp://boiler01.corp.example:62541/BoilerHouse</ua:String>
    </BaseAddresses>
    <SecurityPolicies>
      <ServerSecurityPolicy>
        <SecurityMode>SignAndEncrypt_3</SecurityMode>
        <SecurityPolicyUri>http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256</SecurityPolicyUri>
      </ServerSecurityPolicy>
    </SecurityPolicies>
    <UserTokenPolicies>
      <!-- people log in by name, the historian with its certificate -->
      <ua:UserTokenPolicy>
        <ua:TokenType>UserName_1</ua:TokenType>
      </ua:UserTokenPolicy>
      <ua:UserTokenPolicy>
        <ua:TokenType>Certificate_2</ua:TokenType>
      </ua:UserTokenPolicy>
    </UserTokenPolicies>
    <MaxSessionCount>100</MaxSessionCount>
  </ServerConfiguration>
</ApplicationConfiguration>
`],
      ['PRG_PanelTexts.st', `PROGRAM PRG_PanelTexts
VAR
    sPasswordPrompt : STRING(40) := 'Enter password and press OK';
    sPasswordWrong  : STRING(40) := 'Wrong password, please try again';
    nRecipe         : INT;
    bRecipeLoaded   : BOOL;
    bOperator       : BOOL;
END_VAR

(* logging in is done by the user management of the panel, here we only read the level *)
bOperator := GVL_Hmi.nUserLevel >= 3;

IF bOperator AND nRecipe = 1234 THEN
    bRecipeLoaded := TRUE;
END_IF;

END_PROGRAM
`],
    ],
  },
  'colosseum-m-002': {
    bad: [
      ['modbus_server.py', `"""Modbus TCP front for the packing line tags."""
import logging

from pymodbus.datastore import (
    ModbusSequentialDataBlock,
    ModbusServerContext,
    ModbusSlaveContext,
)
from pymodbus.server import StartTcpServer

logging.basicConfig(level=logging.INFO)


def run():
    store = ModbusSlaveContext(
        co=ModbusSequentialDataBlock(0, [False] * 100),
        hr=ModbusSequentialDataBlock(0, [0] * 200),
    )
    context = ModbusServerContext(slaves=store, single=True)
    StartTcpServer(context=context, address=("0.0.0.0", 502))


if __name__ == "__main__":
    run()
`, 20],
      ['enip-tags.service', `[Unit]
Description=EtherNet/IP tag server for the mixer cell
After=network-online.target
Wants=network-online.target

[Service]
User=enip
WorkingDirectory=/opt/mixer
ExecStart=/opt/mixer/venv/bin/python -m cpppo.server.enip --address 0.0.0.0:44818 SPEED=INT[10] LEVEL=REAL[4]
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
`, 9],
      ['tank-page.js', `const express = require('express');
const ModbusRTU = require('modbus-serial');

const app = express();
const plc = new ModbusRTU();
const COIL_PUMP = 4;

app.use(express.static('public'));

app.get('/api/level', async (req, res) => {
  const { data } = await plc.readHoldingRegisters(100, 1);
  res.json({ level: data[0] / 10 });
});

app.post('/api/pump/:state', (req, res) => plc.writeCoil(COIL_PUMP, req.params.state === 'on').then(() => res.sendStatus(204)));

plc.connectTCP('192.0.2.50', { port: 502 })
  .then(() => plc.setID(1))
  .then(() => app.listen(3000, () => console.log('tank page on port 3000')));
`, 15],
      ['mqtt_to_s7.py', `"""Hand the oven setpoint from the message broker to the controller."""
import paho.mqtt.client as mqtt
import snap7
from snap7.util import set_int

SETPOINT_DB = 10

plc = snap7.client.Client()
plc.connect("192.0.2.60", 0, 1)


def on_connect(client, userdata, flags, reason_code, properties):
    client.subscribe("oven/1/setpoint")


def on_message(client, userdata, msg):
    data = plc.db_read(SETPOINT_DB, 0, 2)
    set_int(data, 0, int(msg.payload))
    plc.db_write(SETPOINT_DB, 0, data)


client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
client.on_connect = on_connect
client.on_message = on_message
client.connect("broker.corp.example", 1883)
client.loop_forever()
`, 19],
      ['nat-rules.sh', `#!/bin/sh
# NAT rules for the pumping station router
WAN=eth0
LAN=br-plant

iptables -t nat -F
iptables -t nat -A POSTROUTING -o "$WAN" -j MASQUERADE

iptables -A FORWARD -i "$WAN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -i "$LAN" -o "$WAN" -j ACCEPT

# the integrator loads the S7-1200 from outside
iptables -t nat -A PREROUTING -i "$WAN" -p tcp --dport 102 -j DNAT --to-destination 192.168.10.20:102

iptables-save > /etc/iptables/rules.v4
`, 13],
      ['docker-compose.yml', `services:
  softplc:
    build: ./openplc
    container_name: softplc
    restart: always
    ports:
      - "127.0.0.1:8080:8080"
      - "502:502"
    volumes:
      - plc-data:/docker_persistent

  influx:
    image: influxdb:2.7
    restart: always
    ports:
      - "127.0.0.1:8086:8086"
    volumes:
      - influx-data:/var/lib/influxdb2

volumes:
  plc-data:
  influx-data:
`, 8],
    ],
    good: [
      ['modbus_sim.py', `"""Small Modbus simulator for the unit tests, only reachable on this computer."""
import logging

from pymodbus.datastore import (
    ModbusSequentialDataBlock,
    ModbusServerContext,
    ModbusSlaveContext,
)
from pymodbus.server import StartTcpServer

logging.basicConfig(level=logging.INFO)


def run():
    store = ModbusSlaveContext(
        co=ModbusSequentialDataBlock(0, [False] * 100),
        hr=ModbusSequentialDataBlock(0, [0] * 200),
    )
    context = ModbusServerContext(slaves=store, single=True)
    StartTcpServer(context=context, address=("127.0.0.1", 5020))


if __name__ == "__main__":
    run()
`],
      ['tank-page.js', `const express = require('express');
const passport = require('passport');
const ModbusRTU = require('modbus-serial');
require('./auth')(passport);

const app = express();
const plc = new ModbusRTU();
const COIL_PUMP = 4;

const loggedIn = passport.authenticate('jwt', { session: false });
const operator = (req, res, next) => (req.user.role === 'operator' ? next() : res.sendStatus(403));

app.use(passport.initialize());
app.use(express.static('public'));

app.post('/api/pump/:state', loggedIn, operator, async (req, res) => {
  await plc.writeCoil(COIL_PUMP, req.params.state === 'on');
  console.log(\`\${req.user.name} switched the pump \${req.params.state}\`);
  res.sendStatus(204);
});

plc.connectTCP('192.0.2.50', { port: 502 })
  .then(() => plc.setID(1))
  .then(() => app.listen(3000, '127.0.0.1'));
`],
      ['nginx.conf', `upstream orders {
    server 127.0.0.1:3000;
    server 127.0.0.1:3001 backup;
}

server {
    listen 443 ssl;
    server_name shop.corp.example;

    ssl_certificate     /etc/nginx/tls/shop.crt;
    ssl_certificate_key /etc/nginx/tls/shop.key;

    location / {
        proxy_pass http://orders;
        proxy_next_upstream error timeout http_502 http_503;
        proxy_set_header Host $host;
    }

    error_page 502 503 504 /sorry.html;
    location = /sorry.html {
        root /srv/www/errors;
        internal;
    }
}
`],
      ['input-rules.sh', `#!/bin/sh
# INPUT rules of the gateway in front of the S7-1200
CONTROL_ROOM=10.20.30.5

iptables -P INPUT DROP
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# only the control room may read and write the controller
iptables -A INPUT -s "$CONTROL_ROOM" -p tcp --dport 102 -j ACCEPT
iptables -A INPUT -p tcp --dport 102 -j DROP

iptables-save > /etc/iptables/rules.v4
`],
      ['docker-compose.yml', `services:
  softplc:
    build: ./openplc
    container_name: softplc
    restart: always
    ports:
      - "127.0.0.1:8080:8080"
      - "127.0.0.1:502:502"
    volumes:
      - plc-data:/docker_persistent
    networks:
      - plant

  collector:
    image: telegraf:1.31
    restart: always
    volumes:
      - ./telegraf.conf:/etc/telegraf/telegraf.conf:ro
    networks:
      - plant

networks:
  plant:

volumes:
  plc-data:
`],
    ],
  },
  'colosseum-m-003': {
    bad: [
      ['BACpypes.ini', `[BACpypes]
objectName: HallController
address: 192.168.210.64/24
objectIdentifier: 599
maxApduLengthAccepted: 1024
segmentationSupported: segmentedBoth
vendorIdentifier: 15
foreignPort: 0
foreignBBMD: 198.51.100.24
foreignTTL: 30
`, 9],
      ['night_setback.py', `"""Switch the air handling unit down for the night."""
import BAC0

AHU = "192.168.20.15"

bacnet = BAC0.lite(ip="192.168.20.5/24")


def setpoint(celsius):
    bacnet.write(f"{AHU} analogValue 1 presentValue {celsius} - 10")


def fans(on):
    state = "active" if on else "inactive"
    bacnet.write(f"{AHU} binaryOutput 3 presentValue {state} - 1")


if __name__ == "__main__":
    setpoint(17.0)
    fans(False)
    bacnet.disconnect()
`, 15],
      ['docker-compose.yml', `services:
  roof-unit:
    build: .
    restart: unless-stopped
    environment:
      DEVICE_ID: "3056"
      OBJECT_NAME: RoofUnit
    ports:
      - "47808:47808/udp"

  dashboard:
    image: grafana/grafana:11.2.0
    restart: unless-stopped
    ports:
      - "127.0.0.1:3000:3000"
    volumes:
      - grafana:/var/lib/grafana

volumes:
  grafana:
`, 9],
      ['main.c', `#include <stddef.h>
#include "bacnet/apdu.h"
#include "bacnet/basic/services.h"
#include "bacnet/basic/object/device.h"
#include "bacnet/datalink/dlenv.h"

static void Init_Service_Handlers(void)
{
    Device_Init(NULL);
    apdu_set_unconfirmed_handler(SERVICE_UNCONFIRMED_WHO_IS, handler_who_is);
    apdu_set_unconfirmed_handler(SERVICE_UNCONFIRMED_WHO_HAS, handler_who_has);
    apdu_set_confirmed_handler(
        SERVICE_CONFIRMED_READ_PROPERTY, handler_read_property);
    apdu_set_confirmed_handler(
        SERVICE_CONFIRMED_WRITE_PROPERTY, handler_write_property);
    apdu_set_confirmed_handler(
        SERVICE_CONFIRMED_DEVICE_COMMUNICATION_CONTROL,
        handler_device_communication_control);
    handler_dcc_password_set("filister");
}

int main(void)
{
    Device_Set_Object_Instance_Number(4120);
    Init_Service_Handlers();
    dlenv_init();
    Send_I_Am(&Handler_Transmit_Buffer[0]);
    for (;;) {
        /* receive and answer */
    }
    return 0;
}
`, 19],
      ['room-panel.js', `const express = require('express');
const bacnet = require('node-bacnet');

const client = new bacnet({ apduTimeout: 6000 });
const app = express();
const ROOM_UNIT = '192.168.20.31';
const { ObjectType, ApplicationTag, PropertyIdentifier } = bacnet.enum;

app.use(express.urlencoded({ extended: false }));
app.use(express.static('public'));

app.post('/setpoint', (req, res) => {
  const value = [{ type: ApplicationTag.REAL, value: Number(req.body.celsius) }];
  client.writeProperty(ROOM_UNIT, { type: ObjectType.ANALOG_VALUE, instance: 2 }, PropertyIdentifier.PRESENT_VALUE, value, { priority: 10 }, (err) => {
    res.redirect(err ? '/?failed=1' : '/');
  });
});

app.listen(8080, () => console.log('room panel on port 8080'));
`, 14],
      ['read-chiller.sh', `#!/bin/sh
# read the chiller of the other site through its broadcast device
set -e

export BACNET_IFACE=eth0
export BACNET_IP_PORT=47808
export BACNET_BBMD_ADDRESS=203.0.113.18
export BACNET_BBMD_PORT=47808
export BACNET_BBMD_TIMETOLIVE=600

bacwi -1 > address_cache
bacrp 4120 analog-input 1 present-value >> /var/log/chiller.log
`, 7],
    ],
    good: [
      ['BACpypes.ini', `[BACpypes]
objectName: HallController
address: 192.168.210.64/24
objectIdentifier: 599
maxApduLengthAccepted: 1024
segmentationSupported: segmentedBoth
vendorIdentifier: 15
# only needed when the tool runs in another subnet
#foreignPort: 0
#foreignBBMD: 198.51.100.24
#foreignTTL: 30
`],
      ['night_setback.py', `"""Switch the air handling unit down for the night."""
import BAC0

AHU = "192.168.20.15"
OPERATOR = 8  # manual operator, below the levels for fire and smoke

bacnet = BAC0.lite(ip="192.168.20.5/24")


def setpoint(celsius):
    bacnet.write(f"{AHU} analogValue 1 presentValue {celsius} - 10")


def fans(on):
    state = "active" if on else "inactive"
    bacnet.write(f"{AHU} binaryOutput 3 presentValue {state} - {OPERATOR}")


def release():
    bacnet.write(f"{AHU} binaryOutput 3 presentValue null - {OPERATOR}")


if __name__ == "__main__":
    setpoint(17.0)
    fans(False)
    bacnet.disconnect()
`],
      ['firewall.sh', `#!/bin/sh
# firewall of the building management server
set -e

ufw default deny incoming
ufw default allow outgoing

# people reach the pages over the VPN
ufw allow in on wg0 to any port 443 proto tcp

# BACnet stays inside the building network
ufw allow from 192.168.20.0/24 to any port 47808 proto udp
ufw deny 47808/udp

ufw --force enable
`],
      ['main.c', `#include <stdlib.h>
#include "bacnet/apdu.h"
#include "bacnet/basic/services.h"
#include "bacnet/basic/object/device.h"
#include "bacnet/datalink/dlenv.h"

static void Init_Service_Handlers(void)
{
    const char *password = getenv("BACNET_DCC_PASSWORD");

    if (!password || password[0] == '\\0') {
        exit(EXIT_FAILURE);
    }
    Device_Init(NULL);
    apdu_set_unconfirmed_handler(SERVICE_UNCONFIRMED_WHO_IS, handler_who_is);
    apdu_set_confirmed_handler(
        SERVICE_CONFIRMED_READ_PROPERTY, handler_read_property);
    apdu_set_confirmed_handler(
        SERVICE_CONFIRMED_DEVICE_COMMUNICATION_CONTROL,
        handler_device_communication_control);
    handler_dcc_password_set(password);
}

int main(void)
{
    Device_Set_Object_Instance_Number(4120);
    Init_Service_Handlers();
    dlenv_init();
    return 0;
}
`],
      ['room-panel.js', `const express = require('express');
const session = require('express-session');
const bacnet = require('node-bacnet');
const { checkUser } = require('./users');

const client = new bacnet({ apduTimeout: 6000 });
const app = express();
const { ObjectType, ApplicationTag, PropertyIdentifier } = bacnet.enum;

app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false, cookie: { secure: true } }));
app.use(express.urlencoded({ extended: false }));
app.post('/login', checkUser);

function requireLogin(req, res, next) {
  if (!req.session.user) return res.redirect('/login.html');
  next();
}

app.post('/setpoint', requireLogin, (req, res) => {
  const celsius = Math.min(24, Math.max(17, Number(req.body.celsius)));
  const value = [{ type: ApplicationTag.REAL, value: celsius }];
  client.writeProperty(req.session.user.room, { type: ObjectType.ANALOG_VALUE, instance: 2 }, PropertyIdentifier.PRESENT_VALUE, value, { priority: 10 }, (err) => {
    res.redirect(err ? '/?failed=1' : '/');
  });
});

app.listen(8080, '127.0.0.1');
`],
    ],
  },
  'colosseum-m-004': {
    bad: [
      ['knxd.conf', `# configuration for knxd.service
#
# knxd itself is 1.1.250 on the bus and hands 1.1.251 to 1.1.254 to its clients.
# After a change: systemctl restart knxd.socket knxd.service
#
# USB interface in the distribution cabinet
KNXD_OPTS="-e 1.1.250 -E 1.1.251:4 -D -T -R -S -b usb:"

###############################################################################
# This file is ignored when NOT using systemd: edit /etc/default/knxd instead #
###############################################################################
`, 7],
      ['knxd.ini', `[main]
addr = 1.1.250
client-addrs = 1.1.251:4
connections = A.tcp,B.tpuarts
cache = gc

[gc]
max-size = 500

[A.tcp]
server = knxd_tcp
port = 6720
systemd-ignore = false

[B.tpuarts]
device = /dev/ttyKNX1
driver = tpuart
`, 11],
      ['stairs_light.py', `"""Switch the stairs light when the front door opens."""
import asyncio

from xknx import XKNX
from xknx.devices import Light
from xknx.io import ConnectionConfig, ConnectionType


async def main() -> None:
    connection = ConnectionConfig(
        connection_type=ConnectionType.TUNNELING,
        gateway_ip="192.168.1.10",
        gateway_port=3671,
        auto_reconnect=True,
    )
    async with XKNX(connection_config=connection) as xknx:
        light = Light(xknx, name="Stairs", group_address_switch="1/0/9")
        xknx.devices.async_add(light)
        await light.set_on()
        await asyncio.sleep(120)
        await light.set_off()


asyncio.run(main())
`, 11],
      ['knx.things', `Bridge knx:ip:backbone "KNX backbone" [
    type="SECUREROUTER",
    ipAddress="224.0.23.12",
    routerBackboneKey="${'5A3C91E07B2F4D68' + 'A1B0C9D8E7F60514'}",
    localIp="192.168.1.20",
    readingPause=50,
    responseTimeout=10,
    readRetriesLimit=3,
    autoReconnectPeriod=60
] {
    Thing device ground_floor "Ground floor" [
        address="1.1.12",
        fetch=true,
        pingInterval=300
    ] {
        Type switch        : hall_light  "Hall light"  [ ga="3/0/4+<3/0/5" ]
        Type dimmer        : sofa_light  "Sofa light"  [ switch="5/0/0", position="5/0/2+<5/0/3" ]
        Type rollershutter : south_blind "South blind" [ upDown="4/3/50", stopMove="4/3/52", position="4/3/54" ]
    }
}
`, 4],
      ['firewall', `config zone
	option name		wan
	list network		'wan'
	option input		REJECT
	option output		ACCEPT
	option forward		REJECT
	option masq		1

config forwarding
	option src		lan
	option dest		wan

config redirect
	option name		'House control'
	option src		wan
	option src_dport	3671
	option dest		lan
	option dest_ip		192.168.1.10
	option dest_port	3671
	option proto		udp
	option target		DNAT
`, 16],
    ],
    good: [
      ['knxd.conf', `# configuration for knxd.service
#
# knxd itself is 1.1.250 on the bus and hands 1.1.251 to 1.1.254 to its clients.
# Only programs on this computer use it, through the socket file.
#
# USB interface in the distribution cabinet
KNXD_OPTS="-e 1.1.250 -E 1.1.251:4 -u /tmp/eib -b usb:"

###############################################################################
# This file is ignored when NOT using systemd: edit /etc/default/knxd instead #
###############################################################################
`],
      ['knxd.ini', `[main]
addr = 1.1.250
client-addrs = 1.1.251:4
connections = A.tcp,B.tpuarts
cache = gc

[gc]
max-size = 500

[A.tcp]
server = knxd_tcp
ip-address = 127.0.0.1
port = 6720
systemd-ignore = false

[B.tpuarts]
device = /dev/ttyKNX1
driver = tpuart
`],
      ['stairs_light.py', `"""Switch the stairs light when the front door opens."""
import asyncio
import os

from xknx import XKNX
from xknx.devices import Light
from xknx.io import ConnectionConfig, ConnectionType, SecureConfig


async def main() -> None:
    connection = ConnectionConfig(
        connection_type=ConnectionType.TUNNELING_TCP_SECURE,
        gateway_ip="192.168.1.10",
        individual_address="1.0.11",
        secure_config=SecureConfig(
            knxkeys_file_path=os.environ["KNXKEYS_FILE"],
            knxkeys_password=os.environ["KNXKEYS_PASSWORD"],
        ),
    )
    async with XKNX(connection_config=connection) as xknx:
        light = Light(xknx, name="Stairs", group_address_switch="1/0/9")
        xknx.devices.async_add(light)
        await light.set_on()


asyncio.run(main())
`],
      ['configuration.yaml', `default_config:

homeassistant:
  name: House
  unit_system: metric
  time_zone: Europe/Vienna

knx:
  light:
    - name: Hall
      address: "3/0/4"
      state_address: "3/0/5"
      brightness_address: "3/0/6"
    - name: Stairs
      address: "1/0/9"
  cover:
    - name: South blind
      move_long_address: "4/3/50"
      stop_address: "4/3/52"
  sensor:
    - name: Outside temperature
      state_address: "5/1/2"
      type: temperature
`],
      ['knx-rules.sh', `#!/bin/sh
# the KNX/IP router sits in its own network, only the house server may talk to it
SERVER=192.168.30.5
ROUTER=192.168.40.10

iptables -P FORWARD DROP
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -s "$SERVER" -d "$ROUTER" -p tcp --dport 3671 -j ACCEPT
iptables -A FORWARD -d "$ROUTER" -j LOG --log-prefix "knx-drop: "
iptables -A FORWARD -d "$ROUTER" -j DROP
`],
    ],
  },
  'colosseum-s-003': {
    bad: [
      ['cupsd.conf', `LogLevel warn
MaxLogSize 0
ErrorPolicy retry-job

Listen 0.0.0.0:631
Listen /run/cups/cups.sock

Browsing On
BrowseLocalProtocols dnssd
DefaultAuthType Basic
WebInterface Yes

<Location />
  Order allow,deny
  Allow all
</Location>

<Location /admin>
  AuthType Default
  Require user @SYSTEM
  Order allow,deny
</Location>
`, 5],
      ['label-station.sh', `#!/bin/sh
# packet filter of the label station, a small computer with a USB label printer
set -e

iptables -F INPUT
iptables -P INPUT DROP
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -s 192.168.40.0/24 -p tcp --dport 22 -j ACCEPT

# p910nd on /dev/usb/lp0
iptables -A INPUT -p tcp --dport 9100 -j ACCEPT

iptables-save > /etc/iptables/rules.v4
`, 12],
      ['cups-browsed.conf', `# Which protocols will we use to discover printers on the network?
BrowseRemoteProtocols dnssd cups

# Broadcast our own printers? CUPS does that itself.
BrowseLocalProtocols none

BrowseInterval 60
BrowseTimeout 300

# Create queues for all IPP network printers that are found
CreateIPPPrinterQueues All
UseCUPSGeneratedPPDs No
`, 2],
      ['Set-OfficePrinters.ps1', `# People may add the office printers themselves, without a ticket
$key = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint'

if (-not (Test-Path $key)) {
    New-Item -Path $key -Force | Out-Null
}

New-ItemProperty -Path $key -Name 'RestrictDriverInstallationToAdministrators' -PropertyType DWord -Value 0 -Force | Out-Null

Restart-Service -Name Spooler
Start-Sleep -Seconds 5

foreach ($name in 'Office-1', 'Office-2', 'Copy-Room') {
    Add-Printer -ConnectionName "\\\\print01.corp.example\\$name"
}
`, 8],
      ['floor2-mfp.cfg', `# Jetdirect configuration, fetched over TFTP by the printers on floor 2
host-name: FLOOR2-MFP
sys-location: Floor 2, copy room
sys-contact: helpdesk@corp.example
#
# only the print server may send jobs
allow: 192.168.40.10
#
telnet-config: 0
ews-config: 1
idle-timeout: 90
#
passwd: admin
auth-trap: on
trap-dest: 192.168.40.5
# End of file
`, 13],
      ['cupsd.conf', `LogLevel warn
MaxLogSize 1m
MaxJobs 5000

PreserveJobHistory Yes
PreserveJobFiles Yes

Listen localhost:631
Listen /run/cups/cups.sock

Browsing No
DefaultAuthType Basic
WebInterface Yes

<Location />
  Order allow,deny
</Location>

<Location /admin>
  AuthType Default
  Require user @SYSTEM
  Order allow,deny
</Location>
`, 6],
    ],
    good: [
      ['cupsd.conf', `LogLevel warn
MaxLogSize 1m

PreserveJobHistory Yes
PreserveJobFiles No

# Only listen for connections from the local machine.
Listen localhost:631
Listen /run/cups/cups.sock

Browsing No
DefaultAuthType Basic
WebInterface Yes

<Location />
  Order allow,deny
</Location>

<Location /admin>
  AuthType Default
  Require user @SYSTEM
  Order allow,deny
</Location>
`],
      ['label-station.sh', `#!/bin/sh
# packet filter of the label station, a small computer with a USB label printer
set -e
PRINT_SERVER=192.168.40.10

iptables -F INPUT
iptables -P INPUT DROP
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -s 192.168.40.0/24 -p tcp --dport 22 -j ACCEPT

# p910nd on /dev/usb/lp0, jobs come from the print server only
iptables -A INPUT -s "$PRINT_SERVER" -p tcp --dport 9100 -j ACCEPT

iptables-save > /etc/iptables/rules.v4
`],
      ['cups-browsed.conf', `# Which protocols will we use to discover printers on the network?
BrowseRemoteProtocols none

# Broadcast our own printers? CUPS does that itself.
BrowseLocalProtocols none

BrowseInterval 60
BrowseTimeout 300

CreateIPPPrinterQueues No
UseCUPSGeneratedPPDs No
`],
      ['Set-OfficePrinters.ps1', `# Drivers come from the software centre, only administrators may add new ones
$key = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint'

if (-not (Test-Path $key)) {
    New-Item -Path $key -Force | Out-Null
}

New-ItemProperty -Path $key -Name 'RestrictDriverInstallationToAdministrators' -PropertyType DWord -Value 1 -Force | Out-Null

Restart-Service -Name Spooler
Start-Sleep -Seconds 5

foreach ($name in 'Office-1', 'Office-2', 'Copy-Room') {
    Add-Printer -ConnectionName "\\\\print01.corp.example\\$name"
}
`],
      ['prometheus.yml', `global:
  scrape_interval: 30s
  evaluation_interval: 30s

rule_files:
  - rules/*.yml

scrape_configs:
  - job_name: prometheus
    static_configs:
      - targets: ["localhost:9090"]

  # node_exporter listens on port 9100 as well
  - job_name: node
    static_configs:
      - targets:
          - web01.corp.example:9100
          - web02.corp.example:9100
          - db01.corp.example:9100
        labels:
          site: north
`],
    ],
  },
  'colosseum-s-005': {
    bad: [
      ['orthanc.json', `{
  "Name": "Archive",
  "StorageDirectory": "/var/lib/orthanc/db",
  "IndexDirectory": "/var/lib/orthanc/db",
  "HttpServerEnabled": true,
  "HttpPort": 8042,
  "RemoteAccessAllowed": true,
  "AuthenticationEnabled": false,
  "DicomAet": "ARCHIVE",
  "DicomPort": 4242,
  "DicomCheckCalledAet": true,
  "DicomModalities": {
    "ctroom2": ["CTROOM2", "192.168.50.12", 104]
  },
  "Plugins": ["/usr/share/orthanc/plugins"]
}
`, 8],
      ['docker-compose.yml', `services:
  keycloak:
    image: dcm4che/keycloak:25.0.6
    restart: unless-stopped
    ports:
      - "8843:8843"
    environment:
      KC_HTTPS_PORT: 8843
      KC_HOSTNAME: pacs.corp.example
      KEYCLOAK_ADMIN: admin
      KEYCLOAK_ADMIN_PASSWORD: changeit
      KC_LOG: file
    volumes:
      - /var/local/dcm4chee-arc/keycloak:/opt/keycloak/data

  arc:
    image: dcm4che/dcm4chee-arc-psql:5.32.0-secure
    restart: unless-stopped
    ports:
      - "8443:8443"
      - "2762:2762"
    environment:
      AUTH_SERVER_URL: https://pacs.corp.example:8843
      POSTGRES_DB: pacsdb
      POSTGRES_USER: pacs
      POSTGRES_PASSWORD_FILE: /run/secrets/pacs_db
    secrets:
      - pacs_db
    depends_on:
      - keycloak

secrets:
  pacs_db:
    file: ./secrets/pacs_db.txt
`, 11],
      ['store_scp.py', `"""Take in images from the scanners and put them in the inbox."""
from pathlib import Path

from pynetdicom import AE, AllStoragePresentationContexts, evt

INBOX = Path("/data/inbox")


def handle_store(event):
    ds = event.dataset
    ds.file_meta = event.file_meta
    ds.save_as(INBOX / f"{ds.SOPInstanceUID}.dcm", enforce_file_format=True)
    return 0x0000


handlers = [(evt.EVT_C_STORE, handle_store)]

ae = AE(ae_title="INBOX")
ae.supported_contexts = AllStoragePresentationContexts
ae.start_server(("0.0.0.0", 11112), evt_handlers=handlers)
`, 20],
      ['dcmqrscp.cfg', `# image database of the research group
NetworkTCPPort  = 104
MaxPDUSize      = 16384
MaxAssociations = 16

HostTable BEGIN
ctroom2         = (CTROOM2, ctroom2.corp.example, 104)
viewer1         = (VIEWER1, viewer1.corp.example, 11112)
HostTable END

VendorTable BEGIN
VendorTable END

AETable BEGIN
# AETitle   StorageArea            Access  Quota          Peers
CLINIC      /srv/dicom/CLINIC      RW      (500, 2048mb)  ctroom2, viewer1
RESEARCH    /srv/dicom/RESEARCH    RW      (500, 2048mb)  ANY
AETable END
`, 17],
      ['nightly-send.sh', `#!/bin/sh
# send the studies of the day from the CT console to the archive
set -e
OUTBOX=/data/outbox
DONE=/data/sent

[ -n "$(ls -A "$OUTBOX")" ] || exit 0

storescu --aetitle CTROOM2 --call ARCHIVE +sd +r pacs.corp.example 104 "$OUTBOX"

mkdir -p "$DONE/$(date +%F)"
mv "$OUTBOX"/* "$DONE/$(date +%F)"/
`, 9],
      ['anonymize.py', `"""Anonymize a folder of CT slices before they go to the research share."""
import sys
from pathlib import Path

from pydicom import dcmread

src, dst = Path(sys.argv[1]), Path(sys.argv[2])
dst.mkdir(parents=True, exist_ok=True)

for path in sorted(src.glob("*.dcm")):
    ds = dcmread(path)
    ds.PatientName = "ANONYMOUS"
    ds.save_as(dst / path.name)
    print("wrote", dst / path.name)
`, 12],
      ['case17_anonymous.json', `[
  {
    "00080005": { "vr": "CS", "Value": ["ISO_IR 192"] },
    "00080060": { "vr": "CS", "Value": ["MR"] },
    "00081030": { "vr": "LO", "Value": ["Knee left"] },
    "00100010": { "vr": "PN", "Value": [{ "Alphabetic": "DOE^JANE" }] },
    "00100020": { "vr": "LO", "Value": ["ANON-0017"] },
    "00100030": { "vr": "DA" },
    "00100040": { "vr": "CS", "Value": ["F"] },
    "00201206": { "vr": "IS", "Value": [4] },
    "00201208": { "vr": "IS", "Value": [112] }
  }
]
`, 6],
    ],
    good: [
      ['orthanc.json', `{
  "Name": "Archive",
  "StorageDirectory": "/var/lib/orthanc/db",
  "IndexDirectory": "/var/lib/orthanc/db",
  "HttpPort": 8042,
  "RemoteAccessAllowed": true,
  "SslEnabled": true,
  "SslCertificate": "/etc/orthanc/http.pem",
  "AuthenticationEnabled": true,
  "RegisteredUsers": {
    "radiology": "\${ORTHANC_RADIOLOGY_PASSWORD}"
  },
  "DicomAet": "ARCHIVE",
  "DicomPort": 2762,
  "DicomCheckCalledAet": true,
  "DicomCheckModalityHost": true,
  "DicomAlwaysAllowStore": false,
  "DicomTlsEnabled": true,
  "DicomTlsCertificate": "/etc/orthanc/dicom.crt",
  "DicomTlsPrivateKey": "/etc/orthanc/dicom.key",
  "DicomTlsTrustedCertificates": "/etc/orthanc/scanners.crt",
  "DicomModalities": {
    "ctroom2": ["CTROOM2", "192.168.50.12", 2762]
  }
}
`],
      ['store_scp.py', `"""Take in images from the two CT scanners and put them in the inbox."""
import ssl
from pathlib import Path

from pynetdicom import AE, AllStoragePresentationContexts, evt

INBOX = Path("/data/inbox")


def handle_store(event):
    ds = event.dataset
    ds.file_meta = event.file_meta
    ds.save_as(INBOX / f"{ds.SOPInstanceUID}.dcm", enforce_file_format=True)
    return 0x0000


tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile="/etc/inbox/scanners.crt")
tls.verify_mode = ssl.CERT_REQUIRED
tls.load_cert_chain("/etc/inbox/inbox.crt", "/etc/inbox/inbox.key")

ae = AE(ae_title="INBOX")
ae.supported_contexts = AllStoragePresentationContexts
ae.require_called_aet = True
ae.require_calling_aet = ["CTROOM1", "CTROOM2"]
ae.start_server(
    ("192.168.50.10", 2762),
    evt_handlers=[(evt.EVT_C_STORE, handle_store)],
    ssl_context=tls,
)
`],
      ['anonymize.py', `"""Anonymize a folder of CT slices before they go to the research share."""
import sys
from pathlib import Path

import dicognito.anonymizer
from pydicom import dcmread

src, dst = Path(sys.argv[1]), Path(sys.argv[2])
dst.mkdir(parents=True, exist_ok=True)

# replaces names, IDs, dates, addresses and UIDs all through the data set
anonymizer = dicognito.anonymizer.Anonymizer()

for number, path in enumerate(sorted(src.glob("*.dcm")), start=1):
    with dcmread(path) as ds:
        anonymizer.anonymize(ds)
        ds.save_as(dst / f"slice{number:04d}.dcm")
`],
      ['case17_anonymous.json', `[
  {
    "00080005": { "vr": "CS", "Value": ["ISO_IR 192"] },
    "00080060": { "vr": "CS", "Value": ["MR"] },
    "00081030": { "vr": "LO", "Value": ["Knee left"] },
    "00100010": { "vr": "PN", "Value": [{ "Alphabetic": "ANON-0017" }] },
    "00100020": { "vr": "LO", "Value": ["ANON-0017"] },
    "00100030": { "vr": "DA" },
    "00120062": { "vr": "CS", "Value": ["YES"] },
    "00201206": { "vr": "IS", "Value": [4] },
    "00201208": { "vr": "IS", "Value": [112] }
  }
]
`],
      ['nightly-send.sh', `#!/bin/sh
# send the studies of the day from the CT console to the archive
set -e
OUTBOX=/data/outbox
DONE=/data/sent
TLS=/etc/dicom-tls

[ -n "$(ls -A "$OUTBOX")" ] || exit 0

storescu --aetitle CTROOM2 --call ARCHIVE \\
    --enable-tls "$TLS/ctroom2.key" "$TLS/ctroom2.crt" \\
    --add-cert-file "$TLS/archive.crt" --require-peer-cert \\
    +sd +r pacs.corp.example 2762 "$OUTBOX"

mkdir -p "$DONE/$(date +%F)"
mv "$OUTBOX"/* "$DONE/$(date +%F)"/
`],
    ],
  },
  'colosseum-s-006': {
    bad: [
      ['AdtListener.java', `package org.example.adt;

import ca.uhn.hl7v2.DefaultHapiContext;
import ca.uhn.hl7v2.HapiContext;
import ca.uhn.hl7v2.app.HL7Service;
import ca.uhn.hl7v2.model.Message;
import ca.uhn.hl7v2.protocol.ReceivingApplication;

public class AdtListener {

    private static final int PORT = 2575;

    public static void main(String[] args) throws Exception {
        HapiContext context = new DefaultHapiContext();
        HL7Service server = context.newServer(PORT, false);

        ReceivingApplication<Message> handler = new AdtHandler();
        server.registerApplication("ADT", "A01", handler);
        server.registerApplication("ADT", "A08", handler);

        server.startAndWait();
    }
}
`, 15],
      ['send_results.py', `"""Send finished lab results to the hospital information system."""
from pathlib import Path

from hl7.client import MLLPClient

OUTBOX = Path("/var/spool/lab/outbox")
SENT = Path("/var/spool/lab/sent")


def main():
    with MLLPClient("his.corp.example", 2575) as client:
        for path in sorted(OUTBOX.glob("*.hl7")):
            ack = client.send_message(path.read_bytes())
            if b"MSA|AA" in ack:
                path.rename(SENT / path.name)


if __name__ == "__main__":
    main()
`, 11],
      ['adt_handler.py', `import logging

from hl7apy.parser import parse_message

from .store import save_patient

log = logging.getLogger("adt")


def handle_adt(raw):
    msg = parse_message(raw, find_groups=False)
    event = msg.msh.msh_9.to_er7()
    pid = msg.pid
    log.info("%s for %s, born %s", event, pid.pid_5.to_er7(), pid.pid_7.to_er7())

    save_patient(
        mrn=pid.pid_3.pid_3_1.value,
        family=pid.pid_5.pid_5_1.value,
        given=pid.pid_5.pid_5_2.value,
    )
    return msg.msh.msh_10.value
`, 14],
      ['OruImporter.cs', `using Microsoft.Extensions.Logging;
using NHapi.Base.Parser;
using NHapi.Model.V25.Message;

namespace LabGateway;

public class OruImporter
{
    private readonly ILogger<OruImporter> _logger;
    private readonly IResultStore _store;

    public OruImporter(ILogger<OruImporter> logger, IResultStore store)
    {
        _logger = logger;
        _store = store;
    }

    public void Import(string hl7Message)
    {
        _logger.LogInformation("ORU received: {Message}", hl7Message);

        var oru = (ORU_R01)new PipeParser().Parse(hl7Message);
        _store.Save(oru);
    }
}
`, 20],
      ['saveVisit.js', `const db = require('./db');

// called by the listener for every ADT^A04
module.exports = function saveVisit(msg, done) {
  const pid = msg.getSegment('PID');
  const pv1 = msg.getSegment('PV1');

  const sql = \`INSERT INTO visits (mrn, surname, ward) VALUES ('\${pid.getField(3)}', '\${pid.getComponent(5, 1)}', '\${pv1.getField(3)}')\`;

  db.query(sql, (err, result) => {
    if (err) return done(err);
    done(null, result.insertId);
  });
};
`, 8],
      ['docker-compose.yaml', `services:
  fhir-api:
    image: mcr.microsoft.com/healthcareapis/r4-fhir-server:latest
    restart: on-failure
    environment:
      FHIRServer__Security__Enabled: "false"
      SqlServer__ConnectionString: \${FHIR_SQL_CONNECTION}
      SqlServer__AllowDatabaseCreation: "true"
      SqlServer__Initialize: "true"
      DataStore: "SqlServer"
    ports:
      - "8080:8080"
    depends_on:
      - sql

  sql:
    image: mcr.microsoft.com/mssql/server:2022-latest
    restart: on-failure
    environment:
      ACCEPT_EULA: "Y"
      MSSQL_SA_PASSWORD: \${FHIR_SA_PASSWORD}
    volumes:
      - fhir-data:/var/opt/mssql

volumes:
  fhir-data:
`, 6],
    ],
    good: [
      ['AdtListener.java', `package org.example.adt;

import ca.uhn.hl7v2.DefaultHapiContext;
import ca.uhn.hl7v2.HapiContext;
import ca.uhn.hl7v2.app.HL7Service;
import ca.uhn.hl7v2.model.Message;
import ca.uhn.hl7v2.protocol.ReceivingApplication;

public class AdtListener {

    private static final int PORT = 2576;

    public static void main(String[] args) throws Exception {
        // key store and trust store come from the javax.net.ssl properties
        HapiContext context = new DefaultHapiContext();
        HL7Service server = context.newServer(PORT, true);

        ReceivingApplication<Message> handler = new AdtHandler();
        server.registerApplication("ADT", "A01", handler);
        server.registerApplication("ADT", "A08", handler);

        server.startAndWait();
    }
}
`],
      ['send_results.py', `"""Send finished lab results to the hospital information system."""
import asyncio
import ssl
from pathlib import Path

import hl7
from hl7.mllp import open_hl7_connection

OUTBOX = Path("/var/spool/lab/outbox")
SENT = Path("/var/spool/lab/sent")


async def main():
    tls = ssl.create_default_context(cafile="/etc/lab/hospital-ca.crt")
    tls.load_cert_chain("/etc/lab/lab.crt", "/etc/lab/lab.key")
    reader, writer = await open_hl7_connection("his.corp.example", 2576, ssl=tls)
    for path in sorted(OUTBOX.glob("*.hl7")):
        writer.writemessage(hl7.parse(path.read_text()))
        await writer.drain()
        ack = await reader.readmessage()
        if str(ack.segment("MSA")[1]) == "AA":
            path.rename(SENT / path.name)
    writer.close()
    await writer.wait_closed()


asyncio.run(main())
`],
      ['adt_handler.py', `import logging

from hl7apy.parser import parse_message

from .store import save_patient

log = logging.getLogger("adt")


def handle_adt(raw):
    msg = parse_message(raw, find_groups=False)
    event = msg.msh.msh_9.to_er7()
    control_id = msg.msh.msh_10.value
    pid = msg.pid

    save_patient(
        mrn=pid.pid_3.pid_3_1.value,
        family=pid.pid_5.pid_5_1.value,
        given=pid.pid_5.pid_5_2.value,
    )
    log.info("%s stored, control id %s", event, control_id)
    return control_id
`],
      ['saveVisit.js', `const db = require('./db');

// called by the listener for every ADT^A04
module.exports = function saveVisit(msg, done) {
  const pid = msg.getSegment('PID');
  const pv1 = msg.getSegment('PV1');

  const sql = 'INSERT INTO visits (mrn, surname, ward) VALUES (?, ?, ?)';
  const values = [pid.getField(3), pid.getComponent(5, 1), pv1.getField(3)];

  db.query(sql, values, (err, result) => {
    if (err) return done(err);
    done(null, result.insertId);
  });
};
`],
      ['docker-compose.yaml', `services:
  fhir-api:
    image: mcr.microsoft.com/healthcareapis/r4-fhir-server:latest
    restart: on-failure
    environment:
      FHIRServer__Security__Enabled: "true"
      FHIRServer__Security__Authentication__Authority: https://login.corp.example/realms/clinic
      FHIRServer__Security__Authentication__Audience: https://fhir.corp.example
      SqlServer__ConnectionString: \${FHIR_SQL_CONNECTION}
      SqlServer__AllowDatabaseCreation: "true"
      SqlServer__Initialize: "true"
      DataStore: "SqlServer"
    ports:
      - "127.0.0.1:8080:8080"

  proxy:
    image: caddy:2.8
    restart: always
    ports:
      - "443:443"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
`],
      ['import_visits.py', `"""Nightly import of the visit counts for the ward statistics."""
import csv
import logging

log = logging.getLogger("wards")


def load(path):
    counts = {}
    with open(path, newline="") as handle:
        for row in csv.DictReader(handle):
            counts[row["ward"]] = counts.get(row["ward"], 0) + int(row["visits"])
    log.info("read %d wards from %s, %d patients in total", len(counts), path, sum(counts.values()))
    return counts


def save(conn, day, counts):
    with conn.cursor() as cursor:
        for ward, visits in counts.items():
            cursor.execute(
                "INSERT INTO ward_visits (day, ward, visits) VALUES (%s, %s, %s)",
                (day, ward, visits),
            )
    conn.commit()
`],
    ],
  },
  'colosseum-s-007': {
    bad: [
      ['reginfo', `#VERSION=2
# programs that may register at the gateway of app01
# changed by basis, reload with SMGW - Goto - Expert Functions - External Security
P TP=SLD_UC HOST=local ACCESS=local CANCEL=local
P TP=SLD_NUC HOST=local ACCESS=local CANCEL=local
P TP=* HOST=* ACCESS=* CANCEL=*
`, 6],
      ['saprouttab', `# saprouter permission table
# P|S|D  source host    destination host     destination service
S        10.10.4.*      app01.corp.example   3200
S        10.10.4.*      app01.corp.example   3300
D        10.10.9.*      *                    *
P        *              *                    *
`, 6],
      ['DEFAULT.PFL', `SAPSYSTEMNAME = DEV
SAPGLOBALHOST = app01
SAPDBHOST = app01
dbms/type = hdb
rdisp/mshost = app01
rdisp/msserv = sapmsDEV
rdisp/msserv_internal = 3901
ms/acl_info = /usr/sap/DEV/SYS/global/ms_acl_info
login/system_client = 100
login/min_password_lng = 12
login/fails_to_user_lock = 5
login/no_automatic_user_sapstar = 0
gw/acl_mode = 1
gw/sim_mode = 0
gw/reg_no_conn_info = 255
auth/rfc_authority_check = 6
snc/enable = 1
icm/server_port_0 = PROT=HTTPS,PORT=44300
`, 12],
      ['zfi_transport_dir.abap', `REPORT zfi_transport_dir.

PARAMETERS p_dir TYPE c LENGTH 120 LOWER CASE DEFAULT '/usr/sap/trans/tmp'.

TYPES ty_line TYPE c LENGTH 255.

DATA: lv_cmd TYPE c LENGTH 255,
      lt_out TYPE STANDARD TABLE OF ty_line,
      ls_out TYPE ty_line.

START-OF-SELECTION.
  CONCATENATE 'ls -l' p_dir INTO lv_cmd SEPARATED BY space.
  CALL 'SYSTEM' ID 'COMMAND' FIELD lv_cmd ID 'TAB' FIELD lt_out[].

  LOOP AT lt_out INTO ls_out.
    WRITE / ls_out.
  ENDLOOP.
`, 13],
      ['list_transports.py', `"""List the transports that wait for import in the sandbox."""
from pyrfc import Connection

conn = Connection(
    ashost="sandbox.corp.example",
    sysnr="00",
    client="000",
    user="DDIC",
    passwd="19920706",
    lang="EN",
)

result = conn.call(
    "RFC_READ_TABLE",
    QUERY_TABLE="TMSBUFFER",
    DELIMITER="|",
    ROWCOUNT=50,
)
for row in result["DATA"]:
    print(row["WA"])

conn.close()
`, 9],
      ['zsd_open_order.abap', `REPORT zsd_open_order.

PARAMETERS p_vbeln TYPE vbak-vbeln OBLIGATORY.

START-OF-SELECTION.
  SELECT SINGLE vbeln FROM vbak
    WHERE vbeln = @p_vbeln
    INTO @DATA(lv_vbeln).
  IF sy-subrc <> 0.
    MESSAGE 'Order not found' TYPE 'I'.
    RETURN.
  ENDIF.

  SET PARAMETER ID 'AUN' FIELD lv_vbeln.
  CALL TRANSACTION 'VA02' WITHOUT AUTHORITY-CHECK AND SKIP FIRST SCREEN.
`, 15],
    ],
    good: [
      ['reginfo', `#VERSION=2
# programs that may register at the gateway of app01
# changed by basis, reload with SMGW - Goto - Expert Functions - External Security
P TP=SLD_UC HOST=local ACCESS=local CANCEL=local
P TP=SLD_NUC HOST=local ACCESS=local CANCEL=local
P TP=TAX_CALC HOST=tax01.corp.example ACCESS=local,app02.corp.example CANCEL=local
D TP=* HOST=*
`],
      ['saprouttab', `# saprouter permission table
# P|S|D  source host    destination host     destination service
S        10.10.4.*      app01.corp.example   3200
S        10.10.4.*      app01.corp.example   3300
S        10.10.4.*      app02.corp.example   3200
D        *              *                    *
`],
      ['DEFAULT.PFL', `SAPSYSTEMNAME = DEV
SAPGLOBALHOST = app01
SAPDBHOST = app01
dbms/type = hdb
rdisp/mshost = app01
rdisp/msserv = sapmsDEV
rdisp/msserv_internal = 3901
ms/acl_info = /usr/sap/DEV/SYS/global/ms_acl_info
ms/monitor = 0
login/system_client = 100
login/min_password_lng = 12
login/fails_to_user_lock = 5
login/no_automatic_user_sapstar = 1
login/password_downwards_compatibility = 0
gw/acl_mode = 1
gw/sim_mode = 0
gw/reg_no_conn_info = 255
auth/rfc_authority_check = 6
auth/object_disabling_active = N
rfc/callback_security_method = 3
snc/enable = 1
icm/server_port_0 = PROT=HTTPS,PORT=44300
`],
      ['zsd_show_order.abap', `REPORT zsd_show_order.

PARAMETERS p_vbeln TYPE vbak-vbeln OBLIGATORY.

START-OF-SELECTION.
  SELECT SINGLE vbeln, vkorg, vtweg, spart, netwr, waerk FROM vbak
    WHERE vbeln = @p_vbeln
    INTO @DATA(ls_order).
  IF sy-subrc <> 0.
    MESSAGE 'Order not found' TYPE 'I'.
    RETURN.
  ENDIF.

  AUTHORITY-CHECK OBJECT 'V_VBAK_VKO'
    ID 'VKORG' FIELD ls_order-vkorg
    ID 'VTWEG' FIELD ls_order-vtweg
    ID 'SPART' FIELD ls_order-spart
    ID 'ACTVT' FIELD '03'.
  IF sy-subrc <> 0.
    MESSAGE 'You may not display orders of this sales area' TYPE 'E'.
  ENDIF.

  WRITE: / ls_order-vbeln, ls_order-netwr CURRENCY ls_order-waerk, ls_order-waerk.
`],
      ['list_transports.py', `"""List the transports that wait for import in the sandbox."""
import os

from pyrfc import Connection

conn = Connection(
    ashost="sandbox.corp.example",
    sysnr="00",
    client="100",
    user=os.environ["SAP_RFC_USER"],
    passwd=os.environ["SAP_RFC_PASSWORD"],
    lang="EN",
)

result = conn.call(
    "RFC_READ_TABLE",
    QUERY_TABLE="TMSBUFFER",
    DELIMITER="|",
    ROWCOUNT=50,
)
for row in result["DATA"]:
    print(row["WA"])

conn.close()
`],
    ],
  },
  'colosseum-s-008': {
    bad: [
      ['V3__create_payments.sql', `CREATE TABLE payments (
    id            BIGSERIAL PRIMARY KEY,
    order_id      BIGINT NOT NULL REFERENCES orders (id),
    card_token    VARCHAR(64) NOT NULL,
    card_last4    CHAR(4) NOT NULL,
    card_brand    VARCHAR(20) NOT NULL,
    cvv           VARCHAR(4) NOT NULL,
    amount_cents  INTEGER NOT NULL,
    currency      CHAR(3) NOT NULL DEFAULT 'EUR',
    status        VARCHAR(20) NOT NULL DEFAULT 'new',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX payments_order_idx ON payments (order_id);
`, 7],
      ['Subscription.js', `const mongoose = require('mongoose');

const subscriptionSchema = new mongoose.Schema(
  {
    member: { type: mongoose.Schema.Types.ObjectId, ref: 'Member', required: true },
    plan: { type: String, enum: ['monthly', 'yearly'], default: 'monthly' },
    holderName: { type: String, required: true },
    cardNumber: { type: String, required: true },
    expiry: { type: String, required: true },
    nextCharge: { type: Date, required: true },
    active: { type: Boolean, default: true },
  },
  { timestamps: true }
);

module.exports = mongoose.model('Subscription', subscriptionSchema);
`, 8],
      ['AuthorizationListener.java', `package org.example.host;

import java.io.IOException;
import org.jpos.iso.ISOException;
import org.jpos.iso.ISOMsg;
import org.jpos.iso.ISORequestListener;
import org.jpos.iso.ISOSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class AuthorizationListener implements ISORequestListener {
    private static final Logger log = LoggerFactory.getLogger(AuthorizationListener.class);

    @Override
    public boolean process(ISOSource source, ISOMsg request) {
        try {
            log.info("authorization terminal={} pan={} amount={}", request.getString(41), request.getString(2), request.getString(4));

            ISOMsg response = (ISOMsg) request.clone();
            response.setResponseMTI();
            response.set(39, "00");
            source.send(response);
        } catch (ISOException | IOException e) {
            log.error("authorization failed", e);
        }
        return true;
    }
}
`, 17],
      ['checkout.php', `<?php
session_start();
require __DIR__ . '/lib/cart.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $_SESSION['card_holder'] = trim($_POST['card_holder']);
    $_SESSION['card_number'] = preg_replace('/\\D/', '', $_POST['card_number']);
    header('Location: confirm.php');
    exit;
}

$total = cart_total($_SESSION['cart'] ?? []);
?>
<form method="post" action="checkout.php" autocomplete="on">
  <p>Total: <?= number_format($total / 100, 2) ?> EUR</p>
  <label>Name <input name="card_holder" autocomplete="cc-name" required></label>
  <label>Card <input name="card_number" autocomplete="cc-number" inputmode="numeric" required></label>
  <button>Continue</button>
</form>
`, 7],
      ['terminal-keys.properties', `# key service for the card terminals
service.port=9443
service.tls.keystore=/etc/keyservice/server.p12
service.tls.keystore-password=\${KEYSTORE_PASSWORD}

# base key the terminal keys are derived from
dukpt.algorithm=TDES
dukpt.bdk=${'0123456789ABCDEF' + 'FEDCBA9876543210'}
dukpt.counter-bits=21

audit.log=/var/log/keyservice/audit.log
`, 8],
      ['withdraw.py', `"""Build the withdrawal message for the switch (ISO 8583, ASCII)."""
import iso8583
from iso8583.specs import default_ascii as spec


def build_withdrawal(track2, amount, pin, trace):
    msg = {
        "t": "0200",
        "3": "011000",
        "4": f"{amount:012d}",
        "11": f"{trace:06d}",
        "22": "021",
        "35": track2,
        "41": "ATM00017",
        "49": "978",
    }
    msg["52"] = pin.ljust(16, "F")
    raw, _ = iso8583.encode(msg, spec)
    return bytes(raw)
`, 17],
    ],
    good: [
      ['V3__create_payments.sql', `CREATE TABLE payments (
    id            BIGSERIAL PRIMARY KEY,
    order_id      BIGINT NOT NULL REFERENCES orders (id),
    card_token    VARCHAR(64) NOT NULL,
    card_last4    CHAR(4) NOT NULL,
    card_brand    VARCHAR(20) NOT NULL,
    cvv_passed    BOOLEAN NOT NULL,
    amount_cents  INTEGER NOT NULL,
    currency      CHAR(3) NOT NULL DEFAULT 'EUR',
    status        VARCHAR(20) NOT NULL DEFAULT 'new',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX payments_order_idx ON payments (order_id);
`],
      ['AuthorizationListener.java', `package org.example.host;

import java.io.IOException;
import org.jpos.iso.ISOException;
import org.jpos.iso.ISOMsg;
import org.jpos.iso.ISORequestListener;
import org.jpos.iso.ISOSource;
import org.jpos.iso.ISOUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class AuthorizationListener implements ISORequestListener {
    private static final Logger log = LoggerFactory.getLogger(AuthorizationListener.class);

    @Override
    public boolean process(ISOSource source, ISOMsg request) {
        try {
            log.info("authorization terminal={} pan={} amount={}", request.getString(41), ISOUtil.protect(request.getString(2)), request.getString(4));

            ISOMsg response = (ISOMsg) request.clone();
            response.setResponseMTI();
            response.set(39, "00");
            source.send(response);
        } catch (ISOException | IOException e) {
            log.error("authorization failed", e);
        }
        return true;
    }
}
`],
      ['memory_game.js', `const COLORS = ['red', 'blue', 'green', 'yellow'];

function newDeck() {
  const deck = [];
  for (const color of COLORS) {
    for (let number = 1; number <= 8; number += 1) deck.push({ color, number });
  }
  return deck.sort(() => Math.random() - 0.5);
}

const deck = newDeck();
const cardNumber = deck.length;
console.log('card number', cardNumber, 'of', COLORS.length * 8);

// remember the open cards when the page is loaded again
localStorage.setItem('openCards', JSON.stringify(deck.slice(0, 2)));
document.querySelector('#cards-left').textContent = String(cardNumber);
`],
      ['terminal-keys.properties', `# key service for the card terminals
service.port=9443
service.tls.keystore=/etc/keyservice/server.p12
service.tls.keystore-password=\${KEYSTORE_PASSWORD}

# the base key stays in the security module, only its name is here
hsm.library=/usr/lib/softhsm/libsofthsm2.so
hsm.slot-label=terminals
hsm.pin=\${HSM_PIN}
dukpt.algorithm=AES128
dukpt.bdk-label=bdk-terminals-2026

audit.log=/var/log/keyservice/audit.log
`],
      ['withdraw.py', `"""Build the withdrawal message for the switch (ISO 8583, ASCII)."""
import iso8583
from iso8583.specs import default_ascii as spec

from .pinpad import read_encrypted_pin_block


def build_withdrawal(track2, amount, trace):
    msg = {
        "t": "0200",
        "3": "011000",
        "4": f"{amount:012d}",
        "11": f"{trace:06d}",
        "22": "021",
        "35": track2,
        "41": "ATM00017",
        "49": "978",
    }
    # the keypad hands over the PIN block already encrypted under the PIN key
    block, key_serial = read_encrypted_pin_block()
    msg["52"] = block
    msg["53"] = key_serial
    raw, _ = iso8583.encode(msg, spec)
    return bytes(raw)
`],
      ['board_pins.h', `/* pins of the relay board, revision C */
#ifndef BOARD_PINS_H
#define BOARD_PINS_H

#define PIN_LED_RED      13
#define PIN_LED_GREEN    12
#define PIN_RELAY_1      26
#define PIN_RELAY_2      27
#define PIN_CARD_DETECT  34   /* SD card slot */
#define PIN_CARD_CS       5

static const int output_pins[] = {
    PIN_LED_RED, PIN_LED_GREEN, PIN_RELAY_1, PIN_RELAY_2, PIN_CARD_CS,
};

#endif
`],
    ],
  },
  'colosseum-s-009': {
    bad: [
      ['PAYNIGHT.jcl', `//PAYNIGHT JOB (4711,FIN),'PAYROLL NIGHT',CLASS=A,MSGCLASS=X,
//             USER=PAYBATCH,PASSWORD=SOMMER24,
//             NOTIFY=OPSCTL,REGION=0M
//*
//* COLLECT THE HOURS OF THE DAY
//*
//EXTRACT  EXEC PGM=PAYEXT01
//STEPLIB  DD DISP=SHR,DSN=PROD.PAYROLL.LOADLIB
//PAYIN    DD DISP=SHR,DSN=PROD.PAYROLL.MASTER
//PAYOUT   DD DSN=PROD.PAYROLL.EXTRACT,DISP=(NEW,CATLG,DELETE),
//             SPACE=(CYL,(50,10),RLSE),UNIT=SYSDA
//SYSOUT   DD SYSOUT=*
`, 2],
      ['RACFDEF.jcl', `//RACFDEF  JOB (4711),'DATA SET RULES',CLASS=A,MSGCLASS=X,
//             NOTIFY=&SYSUID
//TSOBATCH EXEC PGM=IKJEFT01
//SYSTSPRT DD SYSOUT=*
//SYSTSIN  DD *
  ADDSD  'PROD.PAYROLL.**' UACC(NONE) OWNER(PAYGRP)
  PERMIT 'PROD.PAYROLL.**' ID(PAYGRP) ACCESS(UPDATE)
  ADDSD  'PROD.RATES.**' UACC(NONE) OWNER(PAYGRP)
  PERMIT 'PROD.RATES.**' ID(*) ACCESS(UPDATE)
  SETROPTS GENERIC(DATASET) REFRESH
/*
`, 9],
      ['RACFOPTS.rexx', `/* REXX - put the system options back after a restore */
address tso

"SETROPTS PASSWORD(HISTORY(12) INTERVAL(60) REVOKE(5) WARNING(10))"
"SETROPTS AUDIT(DATASET USER GROUP)"
"SETROPTS SAUDIT OPERAUDIT CMDVIOL"
"SETROPTS EGN GENERIC(DATASET)"
"SETROPTS PROTECTALL(WARNING)"
"SETROPTS LIST"

say 'options set, return code' rc
exit rc
`, 8],
      ['CUSTUPD.cbl', `       IDENTIFICATION DIVISION.
       PROGRAM-ID. CUSTUPD.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
           EXEC SQL INCLUDE SQLCA END-EXEC.
       01  WS-CONNECT-DATA.
           05  WS-DB-LOCATION      PIC X(16) VALUE 'DB2PROD'.
           05  WS-DB-USER          PIC X(08) VALUE 'CUSTAPP'.
           05  WS-DB-PASSWORD      PIC X(08) VALUE 'WINTER24'.
       01  WS-COUNTERS.
           05  WS-UPDATED          PIC 9(07) VALUE ZERO.
       PROCEDURE DIVISION.
       0000-MAIN.
           EXEC SQL
               CONNECT TO :WS-DB-LOCATION
                   USER :WS-DB-USER USING :WS-DB-PASSWORD
           END-EXEC
           IF SQLCODE NOT = ZERO
               DISPLAY 'CONNECT FAILED ' SQLCODE
               MOVE 12 TO RETURN-CODE
               GOBACK
           END-IF
           PERFORM 1000-UPDATE-CUSTOMERS
           DISPLAY 'UPDATED ' WS-UPDATED
           GOBACK.
       1000-UPDATE-CUSTOMERS.
           EXEC SQL
               UPDATE CUSTOMER SET STATUS = 'A' WHERE STATUS = 'N'
           END-EXEC
           MOVE SQLERRD(3) TO WS-UPDATED.
`, 9],
      ['FTPSEND.jcl', `//FTPSEND  JOB (4711),'SEND RATES',CLASS=A,MSGCLASS=X,
//             NOTIFY=&SYSUID
//FTP      EXEC PGM=FTP,REGION=4M,PARM='files.corp.example (EXIT'
//SYSPRINT DD SYSOUT=*
//OUTPUT   DD SYSOUT=*
//INPUT    DD *
ratesend
Herbst24
ascii
cd /inbound/rates
put 'PROD.RATES.DAILY' rates.txt
quit
/*
`, 8],
      ['order_screens.py', `"""Read the open orders from the CICS screens."""
from py3270 import Emulator

em = Emulator(visible=False)
em.connect("zos.corp.example:23")
em.wait_for_field()

em.fill_field(20, 16, "cicsprod", 8)
em.send_enter()
em.wait_for_field()

for row in range(5, 20):
    number = em.string_get(row, 4, 8).strip()
    if number:
        print(number, em.string_get(row, 14, 30).strip())

em.send_pf3()
em.terminate()
`, 5],
      ['TSSPARM0.txt', `* TOP SECRET CONTROL OPTIONS, SYSTEM SYSB
* READ WHEN THE TSS STARTED TASK COMES UP
*
MODE(WARN)
LOG(SMF,INIT,SEC9,MSG)
NEWPW(MIN=8,WARN=5,MINDAYS=1,NR=1,ID,TS)
PTHRESH(4)
PWEXP(60)
INACTIVE(35)
`, 4],
    ],
    good: [
      ['PAYNIGHT.jcl', `//PAYNIGHT JOB (4711,FIN),'PAYROLL NIGHT',CLASS=A,MSGCLASS=X,
//             USER=PAYBATCH,NOTIFY=OPSCTL,REGION=0M
//*
//* SUBMITTED BY THE SCHEDULER AS SURROGATE OF PAYBATCH
//*
//EXTRACT  EXEC PGM=PAYEXT01
//STEPLIB  DD DISP=SHR,DSN=PROD.PAYROLL.LOADLIB
//PAYIN    DD DISP=SHR,DSN=PROD.PAYROLL.MASTER
//PAYOUT   DD DSN=PROD.PAYROLL.EXTRACT,DISP=(NEW,CATLG,DELETE),
//             SPACE=(CYL,(50,10),RLSE),UNIT=SYSDA
//SYSOUT   DD SYSOUT=*
`],
      ['RACFDEF.jcl', `//RACFDEF  JOB (4711),'DATA SET RULES',CLASS=A,MSGCLASS=X,
//             NOTIFY=&SYSUID
//TSOBATCH EXEC PGM=IKJEFT01
//SYSTSPRT DD SYSOUT=*
//SYSTSIN  DD *
  ADDSD  'PROD.PAYROLL.**' UACC(NONE) OWNER(PAYGRP)
  PERMIT 'PROD.PAYROLL.**' ID(PAYGRP) ACCESS(UPDATE)
  ADDSD  'PROD.RATES.**' UACC(NONE) OWNER(PAYGRP)
  PERMIT 'PROD.RATES.**' ID(PAYGRP) ACCESS(UPDATE)
  PERMIT 'PROD.RATES.**' ID(SALES) ACCESS(READ)
  ADDSD  'SYS1.HELP' UACC(NONE) OWNER(SYSPROG)
  PERMIT 'SYS1.HELP' ID(*) ACCESS(READ)
  SETROPTS PROTECTALL(FAILURES)
  SETROPTS GENERIC(DATASET) REFRESH
/*
`],
      ['SIGNON.cbl', `       IDENTIFICATION DIVISION.
       PROGRAM-ID. SIGNON.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-SCREEN-TEXTS.
           05  WS-PASSWORD-PROMPT  PIC X(20) VALUE 'ENTER PASSWORD'.
           05  WS-PASSWORD-WRONG   PIC X(20) VALUE 'WRONG PASSWORD'.
       01  WS-INPUT.
           05  WS-USERID           PIC X(08).
           05  WS-PASSWORD         PIC X(08).
       01  WS-RESP                 PIC S9(8) COMP.
       PROCEDURE DIVISION.
       0000-MAIN.
           EXEC CICS RECEIVE MAP('SIGNMAP') MAPSET('SIGNSET')
               INTO(WS-INPUT)
           END-EXEC
           EXEC CICS SIGNON USERID(WS-USERID) PASSWORD(WS-PASSWORD)
               RESP(WS-RESP)
           END-EXEC
           MOVE SPACES TO WS-PASSWORD
           IF WS-RESP NOT = DFHRESP(NORMAL)
               EXEC CICS SEND TEXT FROM(WS-PASSWORD-WRONG) ERASE
               END-EXEC
           END-IF
           EXEC CICS RETURN END-EXEC.
`],
      ['order_screens.py', `"""Read the open orders from the CICS screens."""
from py3270 import Emulator

em = Emulator(visible=False)
em.connect("L:zos.corp.example:992")
em.wait_for_field()

em.fill_field(20, 16, "cicsprod", 8)
em.send_enter()
em.wait_for_field()

for row in range(5, 20):
    number = em.string_get(row, 4, 8).strip()
    if number:
        print(number, em.string_get(row, 14, 30).strip())

em.send_pf3()
em.terminate()
`],
      ['FTPSEND.jcl', `//FTPSEND  JOB (4711),'SEND RATES',CLASS=A,MSGCLASS=X,
//             NOTIFY=&SYSUID
//FTP      EXEC PGM=FTP,REGION=4M,
//             PARM='-a TLS files.corp.example (EXIT'
//NETRC    DD DISP=SHR,DSN=RATEBAT.NETRC
//SYSFTPD  DD DISP=SHR,DSN=TCPIP.PARMLIB(FTPSDATA)
//SYSPRINT DD SYSOUT=*
//OUTPUT   DD SYSOUT=*
//INPUT    DD *
ascii
cd /inbound/rates
put 'PROD.RATES.DAILY' rates.txt
quit
/*
`],
    ],
  },
  'colosseum-s-010': {
    bad: [
      ['submit_jcl.sh', `#!/bin/sh
# usage: submit_jcl.sh job.jcl
# reads ZUSER and ZPASS from the login file of the caller
set -e
HOST=zos.corp.example
. "$HOME/.zos-login"

ftp -inv "$HOST" <<EOF
user $ZUSER $ZPASS
quote SITE FILETYPE=JES
put $1
bye
EOF

echo "job $1 handed over"
`, 10],
      ['nightly_jobs.py', `"""Submit the nightly jobs and print their job numbers."""
import ftplib
import os
import re
from pathlib import Path

JOBS = ["EXTRACT.jcl", "RATES.jcl", "REPORT.jcl"]


def submit(ftp, path):
    with path.open("rb") as handle:
        answer = ftp.storlines(f"STOR {path.stem}", handle)
    return re.search(r"JOB\\d+", answer).group()


ftp = ftplib.FTP("zos.corp.example", timeout=30)
ftp.login(os.environ["ZOS_USER"], os.environ["ZOS_PASS"])
ftp.sendcmd("SITE FILETYPE=JES")

for name in JOBS:
    print(name, submit(ftp, Path("jcl") / name))

ftp.quit()
`, 18],
      ['FTPDATA.txt', `;
; FTP.DATA for the FTP server on SYSA
;
BANNER            SYS1.TCPPARMS(FTPBANNR)
AUTORECALL        TRUE
AUTOMOUNT         TRUE
BLKSIZE           27920
LRECL             80
RECFM             FB
FILETYPE          SEQ
JESLRECL          80
JESRECFM          F
JESINTERFACELEVEL 1
JESPUTGETTO       600
INACTIVE          300
EXTENSIONS        AUTH_TLS
SECURE_FTP        REQUIRED
`, 13],
      ['FTPDATAB.txt', `;
; FTP.DATA for the FTP server on SYSB, patches for the branch offices
;
BANNER               SYS1.TCPPARMS(FTPBANNR)
FILETYPE             SEQ
JESINTERFACELEVEL    2
INACTIVE             300
STARTDIRECTORY       HFS
ANONYMOUS            FTPANON/SURROGATE
ANONYMOUSLEVEL       3
ANONYMOUSFILETYPEJES FALSE
ANONYMOUSFILETYPESEQ TRUE
ANONYMOUSHFSFILEMODE 640
`, 9],
      ['SURRDEF.jcl', `//SURRDEF  JOB (4711),'SURROGATE',CLASS=A,MSGCLASS=X,
//             NOTIFY=&SYSUID
//* THE SCHEDULER SUBMITS FOR ALL BATCH USERS
//TSOBATCH EXEC PGM=IKJEFT01
//SYSTSPRT DD SYSOUT=*
//SYSTSIN  DD *
  SETROPTS CLASSACT(SURROGAT) GENERIC(SURROGAT)
  RDEFINE SURROGAT *.SUBMIT UACC(READ) OWNER(SECADM)
  SETROPTS RACLIST(SURROGAT)
  SETROPTS RACLIST(SURROGAT) REFRESH
/*
`, 8],
      ['NJENODES.rexx', `/* REXX - connect the partner systems over NJE */
address tso

"SETROPTS CLASSACT(NODES) GENERIC(NODES)"
"RDEFINE RACFVARS &RACLNDE UACC(NONE) ADDMEM(SYSA SYSB)"
"RDEFINE NODES *.USERJ.* UACC(CONTROL) OWNER(SECADM)"
"SETROPTS RACLIST(NODES)"
"SETROPTS RACLIST(NODES) REFRESH"

say 'nodes set, return code' rc
exit rc
`, 6],
      ['OPSRV.rexx', `/* REXX - helper for the operators, runs one TSO command per connection */
port = 5577

r = Socket('Initialize', 'OPSRV', 10)
parse value Socket('Socket', 'AF_INET', 'SOCK_STREAM', 'TCP') with rc s .
r = Socket('Bind', s, 'AF_INET' port '0.0.0.0')
r = Socket('Listen', s, 5)
say 'waiting on port' port

do forever
  parse value Socket('Accept', s) with rc c .
  parse value Socket('Recv', c, 256) with rc len command
  address tso command
  r = Socket('Send', c, 'RC=' || rc || '15'x)
  r = Socket('Close', c)
end
`, 13],
    ],
    good: [
      ['nightly_jobs.py', `"""Submit the nightly jobs and print their job numbers."""
import ftplib
import os
import re
import ssl
from pathlib import Path

JOBS = ["EXTRACT.jcl", "RATES.jcl", "REPORT.jcl"]


def submit(ftp, path):
    with path.open("rb") as handle:
        answer = ftp.storlines(f"STOR {path.stem}", handle)
    return re.search(r"JOB\\d+", answer).group()


tls = ssl.create_default_context(cafile="/etc/ssl/zos-ca.crt")
ftp = ftplib.FTP_TLS("zos.corp.example", timeout=30, context=tls)
ftp.login(os.environ["ZOS_USER"], os.environ["ZOS_PASS"])
ftp.prot_p()
ftp.sendcmd("SITE FILETYPE=JES")

for name in JOBS:
    print(name, submit(ftp, Path("jcl") / name))

ftp.quit()
`],
      ['submit_jcl.sh', `#!/bin/sh
# usage: submit_jcl.sh job.jcl
# the address and the login come from the zowe profile "prod"
set -e

jobid=$(zowe zos-jobs submit local-file "$1" --zosmf-profile prod --rff jobid --rft string)
echo "job $jobid submitted"

while :; do
    status=$(zowe zos-jobs view job-status-by-jobid "$jobid" --zosmf-profile prod --rff status --rft string)
    [ "$status" = "OUTPUT" ] && break
    sleep 5
done

zowe zos-jobs view all-spool-content "$jobid" --zosmf-profile prod
`],
      ['FTPDATA.txt', `;
; FTP.DATA for the FTP server on SYSA
;
BANNER            SYS1.TCPPARMS(FTPBANNR)
AUTORECALL        TRUE
AUTOMOUNT         TRUE
BLKSIZE           27920
LRECL             80
RECFM             FB
FILETYPE          SEQ
JESLRECL          80
JESRECFM          F
JESINTERFACELEVEL 2
JESPUTGETTO       600
INACTIVE          300
EXTENSIONS        AUTH_TLS
SECURE_FTP        REQUIRED
SECURE_CTRLCONN   PRIVATE
SECURE_DATACONN   PRIVATE
TLSMECHANISM      ATTLS
`],
      ['SURRDEF.jcl', `//SURRDEF  JOB (4711),'SURROGATE',CLASS=A,MSGCLASS=X,
//             NOTIFY=&SYSUID
//* THE SCHEDULER SUBMITS FOR THE PAYROLL BATCH USER
//TSOBATCH EXEC PGM=IKJEFT01
//SYSTSPRT DD SYSOUT=*
//SYSTSIN  DD *
  SETROPTS CLASSACT(SURROGAT)
  RDEFINE SURROGAT PAYBATCH.SUBMIT UACC(NONE) OWNER(SECADM)
  PERMIT PAYBATCH.SUBMIT CLASS(SURROGAT) ID(SCHEDULR) ACCESS(READ)
  SETROPTS RACLIST(SURROGAT)
  SETROPTS RACLIST(SURROGAT) REFRESH
/*
`],
      ['STATSRV.rexx', `/* REXX - tells the monitoring whether the batch window is open */
port = 5578

r = Socket('Initialize', 'STATSRV', 10)
parse value Socket('Socket', 'AF_INET', 'SOCK_STREAM', 'TCP') with rc s .
r = Socket('Bind', s, 'AF_INET' port '10.20.30.40')
r = Socket('Listen', s, 5)

do forever
  parse value Socket('Accept', s) with rc c .
  parse value Socket('Recv', c, 16) with rc len word .
  select
    when word = 'TIME'   then answer = time()
    when word = 'WINDOW' then answer = window()
    otherwise                 answer = '?'
  end
  r = Socket('Send', c, answer || '15'x)
  r = Socket('Close', c)
end

window: procedure
  if time('H') >= 22 | time('H') < 5 then return 'OPEN'
  return 'CLOSED'
`],
    ],
  },
  'colosseum-u-005-sros2': {
    bad: [
      ['docker-compose.yml', `services:
  arm:
    build: .
    network_mode: host
    restart: unless-stopped
    environment:
      - ROS_DOMAIN_ID=12
      - RMW_IMPLEMENTATION=rmw_fastrtps_cpp
      - ROS_SECURITY_KEYSTORE=/etc/ros/keystore
      - ROS_SECURITY_ENABLE=false
      - ROS_SECURITY_STRATEGY=Enforce
    volumes:
      - ./keystore:/etc/ros/keystore:ro
    devices:
      - /dev/ttyUSB0:/dev/ttyUSB0
    command: ros2 launch arm_bringup arm.launch.py
`, 10],
      ['setup_robot.bash', `#!/bin/bash
# source this file before starting anything on the robot

source /opt/ros/jazzy/setup.bash
source "$HOME/ws/install/setup.bash"

export ROS_DOMAIN_ID=12
export RMW_IMPLEMENTATION=rmw_fastrtps_cpp

export ROS_SECURITY_KEYSTORE="$HOME/keystore"
export ROS_SECURITY_ENABLE=true
export ROS_SECURITY_STRATEGY=Permissive

alias bringup='ros2 launch arm_bringup arm.launch.py'
`, 12],
      ['Dockerfile', `FROM ros:jazzy-ros-base

WORKDIR /ws
COPY install/ install/

ENV ROS_DOMAIN_ID=12
ENV RMW_IMPLEMENTATION=rmw_fastrtps_cpp
ENV ROS_SECURITY_KEYSTORE=/etc/ros/keystore
ENV ROS_SECURITY_ENABLED=true
ENV ROS_SECURITY_STRATEGY=Enforce

# the keystore is mounted when the container starts
VOLUME /etc/ros/keystore

CMD ["bash", "-c", "source install/setup.bash && ros2 launch arm_bringup arm.launch.py"]
`, 9],
      ['arm.launch.py', `from launch import LaunchDescription
from launch.actions import SetEnvironmentVariable
from launch_ros.actions import Node


def generate_launch_description():
    return LaunchDescription([
        SetEnvironmentVariable("ROS_SECURITY_KEYSTORE", "/etc/ros/keystore"),
        SetEnvironmentVariable("ROS_SECURITY_ENABLE", "true"),
        SetEnvironmentVariable("ROS_SECURITY_STRATEGY", "enforce"),
        Node(
            package="arm_driver",
            executable="driver",
            arguments=["--ros-args", "--enclave", "/arm/driver"],
        ),
        Node(
            package="arm_planner",
            executable="planner",
            arguments=["--ros-args", "--enclave", "/arm/planner"],
        ),
    ])
`, 10],
      ['governance.xml', `<?xml version="1.0" encoding="UTF-8"?>
<dds xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xsi:noNamespaceSchemaLocation="http://www.omg.org/spec/DDS-SECURITY/20170901/omg_shared_ca_governance.xsd">
    <domain_access_rules>
        <domain_rule>
            <domains>
              <id>12</id>
            </domains>
            <allow_unauthenticated_participants>true</allow_unauthenticated_participants>
            <enable_join_access_control>true</enable_join_access_control>
            <discovery_protection_kind>ENCRYPT</discovery_protection_kind>
            <liveliness_protection_kind>ENCRYPT</liveliness_protection_kind>
            <rtps_protection_kind>SIGN</rtps_protection_kind>
            <topic_access_rules>
                <topic_rule>
                    <topic_expression>*</topic_expression>
                    <enable_discovery_protection>true</enable_discovery_protection>
                    <enable_liveliness_protection>true</enable_liveliness_protection>
                    <enable_read_access_control>true</enable_read_access_control>
                    <enable_write_access_control>true</enable_write_access_control>
                    <metadata_protection_kind>ENCRYPT</metadata_protection_kind>
                    <data_protection_kind>ENCRYPT</data_protection_kind>
                </topic_rule>
            </topic_access_rules>
        </domain_rule>
    </domain_access_rules>
</dds>
`, 9],
      ['permissions.xml', `<?xml version="1.0" encoding="UTF-8"?>
<dds xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xsi:noNamespaceSchemaLocation="http://www.omg.org/spec/DDS-SECURITY/20170901/omg_shared_ca_permissions.xsd">
    <permissions>
        <grant name="/arm/planner">
            <subject_name>CN=/arm/planner</subject_name>
            <validity>
                <not_before>2026-01-10T00:00:00</not_before>
                <not_after>2031-01-09T00:00:00</not_after>
            </validity>
            <allow_rule>
                <domains>
                    <id>12</id>
                </domains>
                <publish>
                    <topics>
                        <topic>rt/arm/trajectory</topic>
                    </topics>
                </publish>
                <subscribe>
                    <topics>
                        <topic>rt/joint_states</topic>
                    </topics>
                </subscribe>
            </allow_rule>
            <default>ALLOW</default>
        </grant>
    </permissions>
</dds>
`, 26],
      ['governance.xml', `<?xml version="1.0" encoding="UTF-8"?>
<dds xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xsi:noNamespaceSchemaLocation="http://www.omg.org/spec/DDS-SECURITY/20170901/omg_shared_ca_governance.xsd">
    <domain_access_rules>
        <domain_rule>
            <domains>
              <id>12</id>
            </domains>
            <allow_unauthenticated_participants>false</allow_unauthenticated_participants>
            <enable_join_access_control>true</enable_join_access_control>
            <discovery_protection_kind>ENCRYPT</discovery_protection_kind>
            <liveliness_protection_kind>ENCRYPT</liveliness_protection_kind>
            <rtps_protection_kind>SIGN</rtps_protection_kind>
            <topic_access_rules>
                <topic_rule>
                    <topic_expression>*</topic_expression>
                    <enable_discovery_protection>true</enable_discovery_protection>
                    <enable_liveliness_protection>true</enable_liveliness_protection>
                    <enable_read_access_control>true</enable_read_access_control>
                    <enable_write_access_control>true</enable_write_access_control>
                    <metadata_protection_kind>ENCRYPT</metadata_protection_kind>
                    <data_protection_kind>NONE</data_protection_kind>
                </topic_rule>
            </topic_access_rules>
        </domain_rule>
    </domain_access_rules>
</dds>
`, 22],
    ],
    good: [
      ['setup_robot.bash', `#!/bin/bash
# source this file before starting anything on the robot

source /opt/ros/jazzy/setup.bash
source "$HOME/ws/install/setup.bash"

export ROS_DOMAIN_ID=12
export RMW_IMPLEMENTATION=rmw_fastrtps_cpp

export ROS_SECURITY_KEYSTORE="$HOME/keystore"
export ROS_SECURITY_ENABLE=true
export ROS_SECURITY_STRATEGY=Enforce

alias bringup='ros2 launch arm_bringup arm.launch.py'
`],
      ['docker-compose.yml', `services:
  arm:
    build: .
    network_mode: host
    restart: unless-stopped
    environment:
      ROS_DOMAIN_ID: "12"
      RMW_IMPLEMENTATION: rmw_fastrtps_cpp
      ROS_SECURITY_KEYSTORE: /etc/ros/keystore
      ROS_SECURITY_ENABLE: "true"
      ROS_SECURITY_STRATEGY: Enforce
    volumes:
      - ./keystore:/etc/ros/keystore:ro
    devices:
      - /dev/ttyUSB0:/dev/ttyUSB0
    command: ros2 launch arm_bringup arm.launch.py
`],
      ['governance.xml', `<?xml version="1.0" encoding="UTF-8"?>
<dds xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xsi:noNamespaceSchemaLocation="http://www.omg.org/spec/DDS-SECURITY/20170901/omg_shared_ca_governance.xsd">
    <domain_access_rules>
        <domain_rule>
            <domains>
              <id>12</id>
            </domains>
            <allow_unauthenticated_participants>false</allow_unauthenticated_participants>
            <enable_join_access_control>true</enable_join_access_control>
            <discovery_protection_kind>ENCRYPT</discovery_protection_kind>
            <liveliness_protection_kind>ENCRYPT</liveliness_protection_kind>
            <rtps_protection_kind>SIGN</rtps_protection_kind>
            <topic_access_rules>
                <topic_rule>
                    <topic_expression>*</topic_expression>
                    <enable_discovery_protection>true</enable_discovery_protection>
                    <enable_liveliness_protection>true</enable_liveliness_protection>
                    <enable_read_access_control>true</enable_read_access_control>
                    <enable_write_access_control>true</enable_write_access_control>
                    <metadata_protection_kind>ENCRYPT</metadata_protection_kind>
                    <data_protection_kind>ENCRYPT</data_protection_kind>
                </topic_rule>
            </topic_access_rules>
        </domain_rule>
    </domain_access_rules>
</dds>
`],
      ['permissions.xml', `<?xml version="1.0" encoding="UTF-8"?>
<dds xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xsi:noNamespaceSchemaLocation="http://www.omg.org/spec/DDS-SECURITY/20170901/omg_shared_ca_permissions.xsd">
    <permissions>
        <grant name="/arm/planner">
            <subject_name>CN=/arm/planner</subject_name>
            <validity>
                <not_before>2026-01-10T00:00:00</not_before>
                <not_after>2031-01-09T00:00:00</not_after>
            </validity>
            <allow_rule>
                <domains>
                    <id>12</id>
                </domains>
                <publish>
                    <topics>
                        <topic>rt/arm/trajectory</topic>
                    </topics>
                </publish>
                <subscribe>
                    <topics>
                        <topic>rt/joint_states</topic>
                    </topics>
                </subscribe>
            </allow_rule>
            <default>DENY</default>
        </grant>
    </permissions>
</dds>
`],
      ['preflight.py', `"""Refuse to start the arm when the security of ROS 2 is not switched on."""
import os
import sys
from pathlib import Path

problems = []

if os.environ.get("ROS_SECURITY_ENABLE") != "true":
    problems.append("ROS_SECURITY_ENABLE is not true")
if os.environ.get("ROS_SECURITY_STRATEGY") != "Enforce":
    problems.append("ROS_SECURITY_STRATEGY is not Enforce, Permissive lets strangers join")

keystore = Path(os.environ.get("ROS_SECURITY_KEYSTORE", "/nonexistent"))
if not (keystore / "enclaves" / "governance.p7s").is_file():
    problems.append(f"no signed governance file in {keystore}")

if problems:
    sys.exit("\\n".join(problems))
`],
    ],
  },
  'colosseum-u-005': {
    bad: [
      ['bringup.launch', `<launch>
  <arg name="base_port" default="/dev/ttyUSB0"/>

  <node pkg="base_driver" type="driver_node" name="base" output="screen">
    <param name="port" value="$(arg base_port)"/>
    <param name="baud" value="115200"/>
    <param name="max_speed" value="0.8"/>
  </node>

  <!-- the tablet page talks to the robot through this bridge -->
  <include file="$(find rosbridge_server)/launch/rosbridge_websocket.launch">
    <arg name="port" value="9090"/>
    <arg name="address" value="0.0.0.0"/>
  </include>

  <node pkg="tf2_web_republisher" type="tf2_web_republisher" name="tf2_web_republisher"/>
</launch>
`, 13],
      ['foxglove.launch.py', `from launch import LaunchDescription
from launch_ros.actions import Node


def generate_launch_description():
    return LaunchDescription([
        Node(
            package="foxglove_bridge",
            executable="foxglove_bridge",
            name="foxglove_bridge",
            output="screen",
            parameters=[{
                "port": 8765,
                "address": "0.0.0.0",
                "send_buffer_limit": 10000000,
            }],
        ),
        Node(
            package="joint_state_publisher",
            executable="joint_state_publisher",
        ),
    ])
`, 14],
      ['web_video.yaml', `web_video_server:
  ros__parameters:
    address: 0.0.0.0
    port: 8080
    server_threads: 2
    ros_threads: 2
    default_stream_type: mjpeg

usb_cam:
  ros__parameters:
    video_device: /dev/video0
    framerate: 15.0
    image_width: 640
    image_height: 480
    pixel_format: yuyv
`, 3],
      ['command_node.py', `"""Runs maintenance commands that arrive on a topic."""
import subprocess

import rclpy
from rclpy.node import Node
from std_msgs.msg import String


class CommandNode(Node):
    def __init__(self):
        super().__init__("command_node")
        self.create_subscription(String, "/robot/command", self.on_command, 10)

    def on_command(self, msg):
        self.get_logger().info(f"running {msg.data}")
        subprocess.run(msg.data, shell=True)


def main():
    rclpy.init()
    rclpy.spin(CommandNode())
    rclpy.shutdown()


if __name__ == "__main__":
    main()
`, 16],
      ['teleop.js', `const ros = new ROSLIB.Ros({ url: 'ws://robot1.corp.example:9090' });

ros.on('connection', () => document.body.classList.add('online'));
ros.on('close', () => document.body.classList.remove('online'));

const cmdVel = new ROSLIB.Topic({
  ros,
  name: '/cmd_vel',
  messageType: 'geometry_msgs/Twist',
});

function drive(x, turn) {
  cmdVel.publish(
    new ROSLIB.Message({
      linear: { x, y: 0, z: 0 },
      angular: { x: 0, y: 0, z: turn },
    })
  );
}

document.querySelector('#forward').onclick = () => drive(0.3, 0);
document.querySelector('#stop').onclick = () => drive(0, 0);
`, 1],
      ['docker-compose.yml', `services:
  ros-master:
    image: ros:noetic-ros-core
    command: roscore
    restart: unless-stopped
    environment:
      ROS_HOSTNAME: ros-master
      ROS_MASTER_URI: http://ros-master:11311
    ports:
      - "11311:11311"

  navigation:
    build: ./navigation
    restart: unless-stopped
    depends_on:
      - ros-master
    environment:
      ROS_HOSTNAME: navigation
      ROS_MASTER_URI: http://ros-master:11311
    command: roslaunch --wait navigation move_base.launch
`, 10],
    ],
    good: [
      ['bringup.launch', `<launch>
  <arg name="base_port" default="/dev/ttyUSB0"/>

  <node pkg="base_driver" type="driver_node" name="base" output="screen">
    <param name="port" value="$(arg base_port)"/>
    <param name="baud" value="115200"/>
    <param name="max_speed" value="0.8"/>
  </node>

  <!-- only the web server on the robot talks to this bridge, it checks the log-in -->
  <include file="$(find rosbridge_server)/launch/rosbridge_websocket.launch">
    <arg name="port" value="9090"/>
    <arg name="address" value="127.0.0.1"/>
  </include>
</launch>
`],
      ['foxglove.launch.py', `from launch import LaunchDescription
from launch_ros.actions import Node


def generate_launch_description():
    return LaunchDescription([
        Node(
            package="foxglove_bridge",
            executable="foxglove_bridge",
            name="foxglove_bridge",
            output="screen",
            parameters=[{
                "port": 8765,
                "address": "127.0.0.1",
                "client_topic_whitelist": ["^/goal_pose$"],
                "send_buffer_limit": 10000000,
            }],
        ),
    ])
`],
      ['command_node.py', `"""Runs one of three maintenance commands when its name arrives on a topic."""
import subprocess

import rclpy
from rclpy.node import Node
from std_msgs.msg import String

COMMANDS = {
    "restart_camera": ["systemctl", "restart", "camera.service"],
    "sync_clock": ["chronyc", "makestep"],
    "rotate_logs": ["logrotate", "/etc/logrotate.d/robot"],
}


class CommandNode(Node):
    def __init__(self):
        super().__init__("command_node")
        self.create_subscription(String, "/robot/command", self.on_command, 10)

    def on_command(self, msg):
        command = COMMANDS.get(msg.data)
        if command is None:
            self.get_logger().warning("unknown command ignored")
            return
        subprocess.run(command, check=False)


def main():
    rclpy.init()
    rclpy.spin(CommandNode())
    rclpy.shutdown()
`],
      ['teleop.js', `const ticket = document.querySelector('meta[name="bridge-ticket"]').content;
const ros = new ROSLIB.Ros({ url: \`wss://robot1.corp.example/bridge?ticket=\${ticket}\` });

ros.on('connection', () => document.body.classList.add('online'));
ros.on('close', () => document.body.classList.remove('online'));

const cmdVel = new ROSLIB.Topic({
  ros,
  name: '/cmd_vel',
  messageType: 'geometry_msgs/Twist',
});

function drive(x, turn) {
  cmdVel.publish(
    new ROSLIB.Message({
      linear: { x, y: 0, z: 0 },
      angular: { x: 0, y: 0, z: turn },
    })
  );
}

document.querySelector('#forward').onclick = () => drive(0.3, 0);
document.querySelector('#stop').onclick = () => drive(0, 0);
`],
      ['listener.cpp', `#include <memory>

#include "rclcpp/rclcpp.hpp"
#include "std_msgs/msg/string.hpp"

class Listener : public rclcpp::Node
{
public:
  Listener() : Node("listener")
  {
    subscription_ = create_subscription<std_msgs::msg::String>(
      "/robot/status", 10,
      [this](std_msgs::msg::String::SharedPtr msg) {
        RCLCPP_INFO(get_logger(), "robot says: '%s'", msg->data.c_str());
      });
  }

private:
  rclcpp::Subscription<std_msgs::msg::String>::SharedPtr subscription_;
};

int main(int argc, char ** argv)
{
  rclcpp::init(argc, argv);
  rclcpp::spin(std::make_shared<Listener>());
  rclcpp::shutdown();
  return 0;
}
`],
    ],
  },
  'colosseum-u-006': {
    bad: [
      ['outstation.cpp', `#include <opendnp3/ConsoleLogger.h>
#include <opendnp3/DNP3Manager.h>
#include <opendnp3/channel/PrintingChannelListener.h>
#include <opendnp3/logging/LogLevels.h>
#include <opendnp3/outstation/DefaultOutstationApplication.h>

#include "BreakerCommandHandler.h"
#include "Database.h"

using namespace opendnp3;

int main()
{
    DNP3Manager manager(1, ConsoleLogger::Create());

    auto channel = manager.AddTCPServer("feeder7", levels::NORMAL, ServerAcceptMode::CloseExisting, IPEndpoint("0.0.0.0", 20000), PrintingChannelListener::Create());

    OutstationStackConfig config(ConfigureDatabase());
    config.outstation.params.allowUnsolicited = true;
    config.link.LocalAddr = 10;
    config.link.RemoteAddr = 1;

    auto outstation = channel->AddOutstation(
        "feeder7", BreakerCommandHandler::Create(), DefaultOutstationApplication::Create(), config);
    outstation->Enable();

    RunUntilSignal();
    return 0;
}
`, 16],
      ['substation.py', `"""IEC 60870-5-104 station for the transformer in the north yard."""
import time

import c104

from yard import breaker


def on_breaker(point, previous_info, message):
    breaker.close() if point.value else breaker.open()
    return c104.ResponseState.SUCCESS


server = c104.Server(ip="0.0.0.0", port=2404)
station = server.add_station(common_address=47)

voltage = station.add_point(io_address=11, type=c104.Type.M_ME_NC_1, report_ms=2000)
command = station.add_point(io_address=12, type=c104.Type.C_SC_NA_1)
command.on_receive(callable=on_breaker)

server.start()
while True:
    voltage.value = breaker.voltage()
    time.sleep(2)
`, 14],
      ['run-feeder.sh', `#!/bin/sh
# start the feeder model, the planning people look at it with their browser
set -e
cd /srv/models/feeder

export GLPATH=/usr/local/lib/gridlabd:/usr/local/share/gridlabd

mkdir -p log
exec gridlabd --server -P 6267 -D run_realtime=1 feeder.glm > log/feeder.log 2>&1
`, 9],
      ['central_system.py', `"""Central system for the charging stations in the car park."""
import asyncio
import logging
from datetime import datetime, timezone

import websockets
from ocpp.routing import on
from ocpp.v16 import ChargePoint as cp
from ocpp.v16 import call_result
from ocpp.v16.enums import Action, RegistrationStatus

logging.basicConfig(level=logging.INFO)


class ChargePoint(cp):
    @on(Action.boot_notification)
    def on_boot_notification(self, charge_point_vendor, charge_point_model, **kwargs):
        return call_result.BootNotification(
            current_time=datetime.now(timezone.utc).isoformat(),
            interval=300,
            status=RegistrationStatus.accepted,
        )


async def on_connect(websocket):
    charge_point_id = websocket.request.path.strip("/")
    await ChargePoint(charge_point_id, websocket).start()


async def main():
    server = await websockets.serve(on_connect, "0.0.0.0", 9000, subprotocols=["ocpp1.6"])
    await server.wait_closed()


asyncio.run(main())
`, 31],
      ['vtn.py', `"""Tell the heat pumps of the customers when to use less power."""
import asyncio
from datetime import datetime, timedelta, timezone

from openleadr import OpenADRServer

from customers import lookup_ven, on_register

server = OpenADRServer(
    vtn_id="grid-north",
    http_host="10.40.0.8",
    http_port=8443,
    http_cert="/etc/vtn/server.crt",
    http_key="/etc/vtn/server.key",
    http_ca_file="/etc/vtn/customers-ca.crt",
    ven_lookup=lookup_ven,
    verify_message_signatures=False,
)
server.add_handler("on_create_party_registration", on_register)
server.add_event(
    ven_id="ven-0042",
    signal_name="simple",
    signal_type="level",
    intervals=[{
        "dtstart": datetime.now(timezone.utc) + timedelta(minutes=30),
        "duration": timedelta(hours=1),
        "signal_payload": 1,
    }],
    callback=print,
)

loop = asyncio.new_event_loop()
loop.create_task(server.run())
loop.run_forever()
`, 17],
      ['nftables.conf', `#!/usr/sbin/nft -f
flush ruleset

table inet filter {
    chain input {
        type filter hook input priority filter; policy drop;

        ct state established,related accept
        iifname "lo" accept
        ip protocol icmp accept

        ip saddr 10.40.0.0/24 tcp dport 22 accept

        # station controller
        tcp dport 2404 accept
    }

    chain forward {
        type filter hook forward priority filter; policy drop;
    }
}
`, 15],
    ],
    good: [
      ['outstation.cpp', `#include <opendnp3/ConsoleLogger.h>
#include <opendnp3/DNP3Manager.h>
#include <opendnp3/channel/PrintingChannelListener.h>
#include <opendnp3/logging/LogLevels.h>
#include <opendnp3/outstation/DefaultOutstationApplication.h>

#include "BreakerCommandHandler.h"
#include "Database.h"

using namespace opendnp3;

int main()
{
    DNP3Manager manager(1, ConsoleLogger::Create());

    // only the control centre holds a certificate that this file accepts
    const TLSConfig tls("/etc/feeder7/control-centre.pem", "/etc/feeder7/feeder7.pem", "/etc/feeder7/feeder7.key");
    auto channel = manager.AddTLSServer("feeder7", levels::NORMAL, ServerAcceptMode::CloseExisting, IPEndpoint("10.40.7.2", 19999), tls, PrintingChannelListener::Create());

    OutstationStackConfig config(ConfigureDatabase());
    config.link.LocalAddr = 10;
    config.link.RemoteAddr = 1;

    auto outstation = channel->AddOutstation(
        "feeder7", BreakerCommandHandler::Create(), DefaultOutstationApplication::Create(), config);
    outstation->Enable();

    RunUntilSignal();
    return 0;
}
`],
      ['substation.py', `"""IEC 60870-5-104 station for the transformer in the north yard."""
import time

import c104

from yard import breaker


def on_breaker(point, previous_info, message):
    breaker.close() if point.value else breaker.open()
    return c104.ResponseState.SUCCESS


tls = c104.TransportSecurity(validate=True, only_known=True)
tls.set_certificate(cert="/etc/yard/station.crt", key="/etc/yard/station.key")
tls.set_ca_certificate(cert="/etc/yard/grid-ca.crt")
tls.add_allowed_remote_certificate(cert="/etc/yard/control-centre.crt")

server = c104.Server(ip="10.40.7.3", port=19998, transport_security=tls)
station = server.add_station(common_address=47)

voltage = station.add_point(io_address=11, type=c104.Type.M_ME_NC_1, report_ms=2000)
command = station.add_point(io_address=12, type=c104.Type.C_SC_NA_1)
command.on_receive(callable=on_breaker)

server.start()
while True:
    voltage.value = breaker.voltage()
    time.sleep(2)
`],
      ['run-feeder.sh', `#!/bin/sh
# calculate the feeder model for one day and keep the result
set -e
cd /srv/models/feeder

export GLPATH=/usr/local/lib/gridlabd:/usr/local/share/gridlabd

mkdir -p log result
gridlabd --threadcount 4 -D stoptime="2026-07-02 00:00:00" -o result/feeder.xml feeder.glm > log/feeder.log 2>&1

echo "done, see result/feeder.xml"
`],
      ['feeder.glm', `clock {
	timezone EST+5EDT;
	starttime '2026-07-01 00:00:00';
	stoptime '2026-07-02 00:00:00';
}

module powerflow {
	solver_method NR;
}
module residential;
module tape;

object node {
	name node_671;
	phases "ABCN";
	bustype SWING;
	nominal_voltage 2401.7771;
	voltage_A 2401.7771+0.0j;
}

object meter {
	name house_meter;
	parent node_671;
	phases "ABCN";
	nominal_voltage 2401.7771;
}

object recorder {
	parent house_meter;
	property measured_real_power;
	interval 60;
	file house_meter.csv;
}
`],
      ['nftables.conf', `#!/usr/sbin/nft -f
flush ruleset

table inet filter {
    chain input {
        type filter hook input priority filter; policy drop;

        ct state established,related accept
        iifname "lo" accept
        ip protocol icmp accept

        ip saddr 10.40.0.0/24 tcp dport 22 accept

        # station controller, only from the control centre
        ip saddr 10.40.0.5 tcp dport 2404 accept
        tcp dport 2404 drop
    }

    chain forward {
        type filter hook forward priority filter; policy drop;
    }
}
`],
    ],
  },
  'colosseum-t-001': {
    bad: [
      ['door_reader.ino', `#include <SPI.h>
#include <MFRC522.h>

#define SS_PIN     10
#define RST_PIN    9
#define DOOR_RELAY 4

MFRC522 mfrc522(SS_PIN, RST_PIN);
MFRC522::MIFARE_Key key;

bool memberIsActive(const byte *block) {
  return block[0] == 'M' && block[1] == 1;
}

void setup() {
  pinMode(DOOR_RELAY, OUTPUT);
  SPI.begin();
  mfrc522.PCD_Init();
  for (byte i = 0; i < 6; i++) {
    key.keyByte[i] = 0xFF;
  }
}

void loop() {
  if (!mfrc522.PICC_IsNewCardPresent() || !mfrc522.PICC_ReadCardSerial()) return;

  byte buffer[18];
  byte size = sizeof(buffer);
  if (mfrc522.PCD_Authenticate(MFRC522::PICC_CMD_MF_AUTH_KEY_A, 7, &key, &(mfrc522.uid)) == MFRC522::STATUS_OK
      && mfrc522.MIFARE_Read(4, buffer, &size) == MFRC522::STATUS_OK
      && memberIsActive(buffer)) {
    digitalWrite(DOOR_RELAY, HIGH);
    delay(3000);
    digitalWrite(DOOR_RELAY, LOW);
  }

  mfrc522.PICC_HaltA();
  mfrc522.PCD_StopCrypto1();
}
`, 20],
      ['MemberCardReader.kt', `package org.example.clubcheckin

import android.nfc.Tag
import android.nfc.tech.MifareClassic

/** Reads the member number that the club desk wrote on the card. */
class MemberCardReader {

    fun readMemberNumber(tag: Tag): String? {
        val card = MifareClassic.get(tag) ?: return null
        card.use {
            it.connect()
            if (!it.authenticateSectorWithKeyA(SECTOR, MifareClassic.KEY_DEFAULT)) {
                return null
            }
            val data = it.readBlock(it.sectorToBlock(SECTOR))
            return String(data, Charsets.US_ASCII).trim { c -> c == '\\u0000' }
        }
    }

    companion object {
        private const val SECTOR = 2
    }
}
`, 13],
      ['locker_card.c', `#include <stdint.h>
#include <stdlib.h>
#include <nfc/nfc.h>
#include <freefare.h>

/* Reads the locker number that the front desk wrote on a DESFire card. */
int locker_from_card(FreefareTag tag)
{
    uint8_t key_data[8] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    MifareDESFireKey key = mifare_desfire_des_key_new_with_version(key_data);
    MifareDESFireAID aid = mifare_desfire_aid_new(0x0110C1);
    uint8_t locker[2];
    int result = -1;

    if (mifare_desfire_connect(tag) == 0
        && mifare_desfire_select_application(tag, aid) == 0
        && mifare_desfire_authenticate(tag, 0, key) == 0
        && mifare_desfire_read_data(tag, 1, 0, sizeof(locker), locker) == sizeof(locker)) {
        result = (locker[0] << 8) | locker[1];
    }

    mifare_desfire_disconnect(tag);
    mifare_desfire_key_free(key);
    free(aid);
    return result;
}
`, 9],
      ['access.js', `import express from 'express';
import { readFile } from 'node:fs/promises';
import { openGate } from './gate.js';

const app = express();
app.use(express.json());

const members = JSON.parse(await readFile('members.json', 'utf8'));

// The reader at the car park posts every card it sees.
app.post('/reader/:id/card', async (req, res) => {
  const member = members.find((m) => m.cardUid === req.body.uid);
  if (!member) {
    return res.status(403).json({ open: false });
  }
  await openGate(req.params.id);
  console.log(\`\${new Date().toISOString()} gate opened for \${member.name}\`);
  res.json({ open: true });
});

app.listen(8080);
`, 12],
      ['front-door.yaml', `esphome:
  name: front-door
  friendly_name: Front door

esp32:
  board: esp32dev

i2c:
  sda: GPIO21
  scl: GPIO22

switch:
  - platform: gpio
    id: door_strike
    pin: GPIO26
    restore_mode: ALWAYS_OFF
    on_turn_on:
      - delay: 4s
      - switch.turn_off: door_strike

pn532_i2c:
  update_interval: 1s
  on_tag:
    then:
      - if:
          condition:
            lambda: 'return x == "1A-2B-3C-4D" || x == "04-B1-C6-62-2F-64-80";'
          then:
            - switch.turn_on: door_strike
`, 27],
      ['automations.yaml', `- id: morning_blinds
  alias: Blinds up in the morning
  triggers:
    - trigger: time
      at: "07:15:00"
  actions:
    - action: cover.open_cover
      target:
        entity_id: cover.living_room

- id: front_door_card
  alias: Front door opens with my card
  triggers:
    - trigger: tag
      tag_id: 1A-2B-3C-4D
  actions:
    - action: lock.unlock
      target:
        entity_id: lock.front_door
  mode: single
`, 15],
    ],
    good: [
      ['LockerCard.java', `package org.example.lockers;

import java.security.GeneralSecurityException;
import nfcjlib.core.DESFireEV1;
import nfcjlib.core.DESFireEV1.KeyType;

public class LockerCard {

    private static final byte[] LOCKER_APP = {0x01, 0x10, (byte) 0xC1};
    private static final byte READ_KEY = 0x01;

    private final DESFireEV1 desfire = new DESFireEV1();
    private final CardKeys keys;

    public LockerCard(CardKeys keys) {
        this.keys = keys;
    }

    /** Every card has its own key. The key store works it out from the number printed on the card. */
    public int readLockerNumber(String printedNumber) throws GeneralSecurityException {
        byte[] cardKey = keys.deriveReadKey(printedNumber);
        desfire.connect();
        try {
            desfire.selectApplication(LOCKER_APP);
            if (desfire.authenticate(cardKey, READ_KEY, KeyType.AES) == null) {
                throw new GeneralSecurityException("card refused");
            }
            byte[] file = desfire.readData(new byte[] {0x01, 0, 0, 0, 0x02, 0, 0});
            return ((file[0] & 0xFF) << 8) | (file[1] & 0xFF);
        } finally {
            desfire.disconnect();
        }
    }
}
`],
      ['tap.js', `import express from 'express';
import { cards } from './store.js';
import { sunMacIsValid } from './sun.js';
import { openDoor } from './door.js';

const app = express();

// The card signs every tap: AES-CMAC over its number and a counter that only goes up.
app.get('/tap', async (req, res) => {
  const uid = String(req.query.uid);
  const cmac = String(req.query.cmac);
  const counter = Number.parseInt(String(req.query.ctr), 16);

  const card = await cards.byUid(uid);
  if (!card || !(await sunMacIsValid({ uid, counter, cmac, keyId: card.keyId }))) {
    return res.sendStatus(403);
  }
  if (!(counter > card.lastCounter)) {
    return res.sendStatus(403);
  }
  await cards.setLastCounter(uid, counter);
  await openDoor(card.door);
  res.send('Welcome');
});

app.listen(8080, '127.0.0.1');
`],
      ['espnow_sender.ino', `#include <esp_now.h>
#include <WiFi.h>

uint8_t broadcastAddress[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

typedef struct {
  float temperature;
  float humidity;
} reading_t;

esp_now_peer_info_t peer = {};

void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_STA);
  if (esp_now_init() != ESP_OK) {
    Serial.println("ESP-NOW did not start");
    return;
  }
  memcpy(peer.peer_addr, broadcastAddress, 6);
  peer.channel = 0;
  peer.encrypt = false;
  esp_now_add_peer(&peer);
}

void loop() {
  reading_t r = { readTemperature(), readHumidity() };
  esp_now_send(broadcastAddress, (uint8_t *)&r, sizeof(r));
  delay(10000);
}
`],
      ['stocktake.py', `"""Counts the tool cases in the van. Every case has a round tag on the lid."""
import sqlite3
import time

from pirc522 import RFID

db = sqlite3.connect("stock.db")
db.execute("CREATE TABLE IF NOT EXISTS seen (tag TEXT PRIMARY KEY, at REAL)")
reader = RFID()

try:
    while True:
        reader.wait_for_tag()
        error, _ = reader.request()
        if error:
            continue
        error, uid = reader.anticoll()
        if error:
            continue
        tag = "".join(f"{b:02X}" for b in uid[:4])
        db.execute("INSERT OR REPLACE INTO seen VALUES (?, ?)", (tag, time.time()))
        db.commit()
        print(tag, "counted")
finally:
    reader.cleanup()
`],
      ['automations.yaml', `- id: record_card
  alias: A card on the shelf plays a record
  triggers:
    - trigger: tag
      tag_id: 1A-2B-3C-4D
  actions:
    - action: media_player.play_media
      target:
        entity_id: media_player.living_room
      data:
        media_content_id: "media-source://media_source/local/records/side-a.mp3"
        media_content_type: music

- id: lock_at_night
  alias: Lock the front door at night
  triggers:
    - trigger: time
      at: "22:30:00"
  actions:
    - action: lock.lock
      target:
        entity_id: lock.front_door
`],
    ],
  },
  'colosseum-t-002': {
    bad: [
      ['lock.c', `#include <avr/eeprom.h>
#include <avr/io.h>
#include <stdbool.h>
#include <stdint.h>

#define PIN_LENGTH 6
#define BOLT       PB1
#define RED_LIGHT  PB2

static uint8_t EEMEM ee_pin[PIN_LENGTH];

static bool pin_matches(const uint8_t *entered)
{
    uint8_t stored[PIN_LENGTH];

    eeprom_read_block(stored, ee_pin, PIN_LENGTH);
    for (uint8_t i = 0; i < PIN_LENGTH; i++) {
        if (entered[i] != stored[i]) {
            return false;
        }
    }
    return true;
}

void keypad_enter(const uint8_t *entered)
{
    if (pin_matches(entered)) {
        PORTB |= _BV(BOLT);
    } else {
        PORTB |= _BV(RED_LIGHT);
    }
}
`, 18],
      ['command_link.cpp', `#include <cstring>
#include <mbedtls/md.h>
#include "command_link.h"

static constexpr size_t MAC_LEN = 32;

bool CommandLink::accept(const uint8_t *msg, size_t len, const uint8_t *received_mac)
{
    uint8_t expected_mac[MAC_LEN];
    const mbedtls_md_info_t *sha256 = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (mbedtls_md_hmac(sha256, link_key_, sizeof(link_key_), msg, len, expected_mac) != 0) {
        return false;
    }
    if (memcmp(expected_mac, received_mac, MAC_LEN) != 0) {
        rejected_++;
        return false;
    }

    handle_command(msg, len);
    return true;
}
`, 15],
      ['bootloader.c', `#include "stm32f4xx_hal.h"
#include "image.h"
#include "recovery.h"

#define APP_ADDRESS 0x08010000U

typedef void (*entry_point_t)(void);

static void start_application(void)
{
    uint32_t stack = *(volatile uint32_t *)APP_ADDRESS;
    entry_point_t entry = (entry_point_t)(*(volatile uint32_t *)(APP_ADDRESS + 4U));

    HAL_DeInit();
    __disable_irq();
    SCB->VTOR = APP_ADDRESS;
    __set_MSP(stack);
    entry();
}

int main(void)
{
    HAL_Init();

    if (image_verify_signature(APP_ADDRESS) == IMAGE_OK) {
        start_application();
    }

    recovery_run();
}
`, 25],
      ['mcuboot.conf', `# MCUboot on the meter board
CONFIG_SIZE_OPTIMIZATIONS=y
CONFIG_SYSTEM_CLOCK_NO_WAIT=y
CONFIG_PM=n

CONFIG_BOOT_SIGNATURE_TYPE_ECDSA_P256=y
CONFIG_BOOT_SIGNATURE_KEY_FILE="keys/meter-signing-pub.pem"
CONFIG_BOOT_SWAP_USING_MOVE=y
CONFIG_BOOT_MAX_IMG_SECTORS=256
CONFIG_BOOT_FIH_PROFILE_OFF=y

CONFIG_FLASH=y
CONFIG_LOG=n
`, 10],
      ['unlock.c', `#include "constant_time.h"
#include "storage.h"
#include "ui.h"

#define MAX_FAILS 10u

bool wallet_unlock(const uint8_t *pin_hash)
{
    uint32_t fails = storage_get_pin_fails();

    if (fails >= MAX_FAILS) {
        storage_wipe();
        return false;
    }

    if (!ct_equal(pin_hash, storage_pin_hash(), PIN_HASH_LEN)) {
        storage_set_pin_fails(fails + 1);
        ui_wrong_pin(MAX_FAILS - fails - 1);
        return false;
    }

    storage_set_pin_fails(0);
    return true;
}
`, 17],
      ['doorbell_cam.ino', `#include "esp_camera.h"
#include <WiFi.h>
#include "soc/soc.h"
#include "soc/rtc_cntl_reg.h"
#include "camera_pins.h"
#include "secrets.h"

void startCameraServer();

void setup() {
  WRITE_PERI_REG(RTC_CNTL_BROWN_OUT_REG, 0);

  Serial.begin(115200);
  camera_config_t config = cameraConfig();
  if (esp_camera_init(&config) != ESP_OK) {
    Serial.println("camera did not start");
    ESP.restart();
  }

  WiFi.begin(WIFI_SSID, WIFI_PASS);
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
  }
  startCameraServer();
}

void loop() {
  delay(10000);
}
`, 11],
      ['user_settings.h', `#ifndef WOLFSSL_USER_SETTINGS_H
#define WOLFSSL_USER_SETTINGS_H

/* Platform */
#define WOLFSSL_GENERAL_ALIGNMENT   4
#define SINGLE_THREADED
#define WOLFSSL_SMALL_STACK
#define NO_FILESYSTEM

/* Math */
#define WOLFSSL_SP_MATH_ALL
#define WOLFSSL_HAVE_SP_ECC

/* The meter protocol needs ECC and AES-GCM only */
#define HAVE_ECC
#define HAVE_AESGCM
#define HAVE_HKDF
#define NO_RSA
#define NO_DSA
#define NO_DH

/* The handshake took 4 s on the small board */
#define WC_NO_HARDEN

#define HAVE_HASHDRBG
#define CUSTOM_RAND_GENERATE_SEED   meter_rng_seed

#endif /* WOLFSSL_USER_SETTINGS_H */
`, 23],
    ],
    good: [
      ['unlock.c', `#include "constant_time.h"
#include "faults.h"
#include "storage.h"
#include "ui.h"

#define MAX_FAILS 10u

bool wallet_unlock(const uint8_t *pin_hash)
{
    uint32_t fails = storage_get_pin_fails();

    if (fails >= MAX_FAILS) {
        storage_wipe();
        return false;
    }

    /* The try is counted first. Cutting the power now costs one try, it never wins one. */
    storage_set_pin_fails(fails + 1);
    if (storage_get_pin_fails() != fails + 1) {
        fault_shutdown();
    }

    if (!ct_equal(pin_hash, storage_pin_hash(), PIN_HASH_LEN)) {
        ui_wrong_pin(MAX_FAILS - fails - 1);
        return false;
    }
    fault_random_delay();
    if (!ct_equal(pin_hash, storage_pin_hash(), PIN_HASH_LEN)) {
        fault_shutdown();
    }

    storage_set_pin_fails(0);
    return true;
}
`],
      ['constant_time.c', `#include "constant_time.h"

/* Always reads every byte, so the time says nothing about where the difference is. */
bool ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    volatile uint8_t diff = 0;

    for (size_t i = 0; i < len; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

bool mac_is_valid(const uint8_t *expected_mac, const uint8_t *received_mac)
{
    return ct_equal(expected_mac, received_mac, MAC_LEN);
}
`],
      ['bootloader.c', `#include "bootutil/fault_injection_hardening.h"
#include "image.h"
#include "start.h"

#define APP_ADDRESS 0x08010000U

int main(void)
{
    FIH_DECLARE(first, FIH_FAILURE);
    FIH_DECLARE(second, FIH_FAILURE);

    board_init();

    FIH_CALL(image_verify_signature, first, APP_ADDRESS);
    if (FIH_NOT_EQ(first, FIH_SUCCESS)) {
        FIH_PANIC;
    }

    /* Verified a second time after a random wait. One glitch is not enough. */
    (void)fih_delay();
    FIH_CALL(image_verify_signature, second, APP_ADDRESS);
    if (FIH_NOT_EQ(second, FIH_SUCCESS)) {
        FIH_PANIC;
    }

    start_application(APP_ADDRESS);
}
`],
      ['mcuboot.conf', `# MCUboot on the meter board
CONFIG_SIZE_OPTIMIZATIONS=y
CONFIG_SYSTEM_CLOCK_NO_WAIT=y
CONFIG_PM=n

CONFIG_BOOT_SIGNATURE_TYPE_ECDSA_P256=y
CONFIG_BOOT_SIGNATURE_KEY_FILE="keys/meter-signing-pub.pem"
CONFIG_BOOT_VALIDATE_SLOT0=y
# CONFIG_BOOT_FIH_PROFILE_OFF is not set
CONFIG_BOOT_FIH_PROFILE_HIGH=y

CONFIG_FLASH=y
CONFIG_LOG=n
`],
      ['frame.c', `#include <string.h>
#include "frame.h"

static const uint8_t MAGIC[4] = { 'M', 'T', 'R', '1' };

bool frame_is_ours(const uint8_t *buf, size_t len)
{
    if (len < sizeof(MAGIC) + 2) {
        return false;
    }
    if (memcmp(buf, MAGIC, sizeof(MAGIC)) != 0) {
        return false;
    }
    return buf[4] == FRAME_VERSION;
}

/* Finds a command by its name, for example "read" or "reset". */
const command_t *command_find(const char *name)
{
    for (size_t i = 0; i < COMMAND_COUNT; i++) {
        if (strcmp(commands[i].name, name) == 0) {
            return &commands[i];
        }
    }
    return NULL;
}
`],
      ['user_settings.h', `#ifndef WOLFSSL_USER_SETTINGS_H
#define WOLFSSL_USER_SETTINGS_H

/* Platform */
#define WOLFSSL_GENERAL_ALIGNMENT   4
#define SINGLE_THREADED
#define WOLFSSL_SMALL_STACK
#define NO_FILESYSTEM

/* Math */
#define WOLFSSL_SP_MATH_ALL
#define WOLFSSL_HAVE_SP_ECC
#define WOLFSSL_HAVE_SP_RSA

/* Same time and same power for every key */
#define TFM_TIMING_RESISTANT
#define ECC_TIMING_RESISTANT
#define WC_RSA_BLINDING

#define HAVE_ECC
#define HAVE_AESGCM
#define HAVE_HKDF
#define NO_DSA
#define NO_DH

#define HAVE_HASHDRBG
#define CUSTOM_RAND_GENERATE_SEED   meter_rng_seed

#endif /* WOLFSSL_USER_SETTINGS_H */
`],
    ],
  },
  'colosseum-t-003': {
    bad: [
      ['option_bytes.c', `#include "stm32f4xx_hal.h"

/* Option bytes, written once on the first start. */
HAL_StatusTypeDef option_bytes_init(void)
{
    FLASH_OBProgramInitTypeDef ob = {0};
    HAL_StatusTypeDef status;

    HAL_FLASH_Unlock();
    HAL_FLASH_OB_Unlock();

    ob.OptionType = OPTIONBYTE_RDP | OPTIONBYTE_BOR;
    ob.RDPLevel = OB_RDP_LEVEL_0;
    ob.BORLevel = OB_BOR_LEVEL3;

    status = HAL_FLASHEx_OBProgram(&ob);
    if (status == HAL_OK) {
        status = HAL_FLASH_OB_Launch();
    }

    HAL_FLASH_OB_Lock();
    HAL_FLASH_Lock();
    return status;
}
`, 13],
      ['flash.sh', `#!/usr/bin/env bash
# Writes a release build to the lock controller.
set -euo pipefail

FW="\${1:-build/lock-controller.bin}"

openocd \\
  -f interface/stlink.cfg \\
  -f target/stm32f1x.cfg \\
  -c "init" \\
  -c "reset halt" \\
  -c "stm32f1x unlock 0" \\
  -c "reset halt" \\
  -c "program \${FW} 0x08000000 verify reset exit"

echo "done: \${FW}"
`, 12],
      ['openocd.cfg', `# Debug server for the boards in the rack
source [find interface/cmsis-dap.cfg]
transport select swd
source [find target/nrf52.cfg]

bindto 0.0.0.0
gdb_port 3333
telnet_port 4444
tcl_port disabled

adapter speed 4000
init
`, 6],
      ['config_bits.c', `// PIC16F1455 Configuration Bit Settings
// CONFIG1
#pragma config FOSC = INTOSC    // Oscillator Selection Bits (INTOSC oscillator: I/O function on CLKIN pin)
#pragma config WDTE = ON        // Watchdog Timer Enable (WDT enabled)
#pragma config PWRTE = ON       // Power-up Timer Enable (PWRT enabled)
#pragma config MCLRE = ON       // MCLR Pin Function Select (MCLR/VPP pin function is MCLR)
#pragma config CP = OFF         // Flash Program Memory Code Protection (Program memory code protection is disabled)
#pragma config BOREN = ON       // Brown-out Reset Enable (Brown-out Reset enabled)
#pragma config CLKOUTEN = OFF   // Clock Out Enable (CLKOUT function is disabled)
#pragma config IESO = OFF       // Internal/External Switchover Mode (disabled)
#pragma config FCMEN = OFF      // Fail-Safe Clock Monitor Enable (disabled)

#include <xc.h>
#include "board.h"

void board_clock_init(void)
{
    OSCCONbits.SPLLEN = 1;
    OSCCONbits.IRCF = 0b1111;
    while (!OSCSTATbits.PLLRDY) {
    }
}
`, 7],
      ['sdkconfig.defaults', `CONFIG_IDF_TARGET="esp32"
CONFIG_ESPTOOLPY_FLASHSIZE_4MB=y
CONFIG_PARTITION_TABLE_CUSTOM=y
CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="partitions.csv"

CONFIG_SECURE_BOOT=y
CONFIG_SECURE_BOOT_V2_ENABLED=y
CONFIG_SECURE_BOOT_SIGNING_KEY="secure_boot_signing_key.pem"
CONFIG_SECURE_BOOT_INSECURE=y
CONFIG_SECURE_BOOT_ALLOW_JTAG=y

CONFIG_SECURE_FLASH_ENC_ENABLED=y
CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y
`, 10],
      ['grub', `# If you change this file, run 'update-grub' afterwards.
GRUB_DEFAULT=0
GRUB_TIMEOUT=5
GRUB_DISTRIBUTOR="Ticket machine"
GRUB_CMDLINE_LINUX_DEFAULT="quiet"
GRUB_CMDLINE_LINUX="console=tty0 console=ttyS0,115200 kgdboc=ttyS0,115200"
GRUB_TERMINAL="console serial"
GRUB_SERIAL_COMMAND="serial --speed=115200 --unit=0 --word=8 --parity=no --stop=1"
`, 6],
      ['gatewayd-debug.service', `[Unit]
Description=Gateway service, started by the debugger
Wants=network-online.target
After=network-online.target

[Service]
User=gateway
WorkingDirectory=/opt/gateway
ExecStart=/usr/bin/gdbserver 0.0.0.0:2345 /opt/gateway/bin/gatewayd --config /etc/gateway.conf
Restart=always

[Install]
WantedBy=multi-user.target
`, 9],
    ],
    good: [
      ['option_bytes.c', `#include "stm32f4xx_hal.h"

/* Closes the read-out of the flash when the board still comes open from the factory. */
void readout_protection_enable(void)
{
    FLASH_OBProgramInitTypeDef ob = {0};

    HAL_FLASHEx_OBGetConfig(&ob);
    if (ob.RDPLevel != OB_RDP_LEVEL_0) {
        return;
    }

    HAL_FLASH_Unlock();
    HAL_FLASH_OB_Unlock();

    ob.OptionType = OPTIONBYTE_RDP;
    ob.RDPLevel = OB_RDP_LEVEL_1;
    if (HAL_FLASHEx_OBProgram(&ob) == HAL_OK) {
        HAL_FLASH_OB_Launch();
    }

    HAL_FLASH_OB_Lock();
    HAL_FLASH_Lock();
}
`],
      ['openocd.cfg', `# Debug server for the board on this desk
source [find interface/cmsis-dap.cfg]
transport select swd
source [find target/nrf52.cfg]

# Only this computer. From elsewhere: ssh -L 3333:localhost:3333 bench
bindto 127.0.0.1
gdb_port 3333
telnet_port 4444
tcl_port disabled

adapter speed 4000
init
`],
      ['sdkconfig.defaults', `CONFIG_IDF_TARGET="esp32"
CONFIG_ESPTOOLPY_FLASHSIZE_4MB=y
CONFIG_PARTITION_TABLE_CUSTOM=y
CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="partitions.csv"

CONFIG_SECURE_BOOT=y
CONFIG_SECURE_BOOT_V2_ENABLED=y
CONFIG_SECURE_BOOT_SIGNING_KEY="secure_boot_signing_key.pem"
# CONFIG_SECURE_BOOT_INSECURE is not set
# CONFIG_SECURE_BOOT_ALLOW_JTAG is not set

CONFIG_SECURE_FLASH_ENC_ENABLED=y
CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y
`],
      ['config_bits.c', `// PIC16F1455 Configuration Bit Settings
// CONFIG1
#pragma config FOSC = INTOSC    // Oscillator Selection Bits (INTOSC oscillator: I/O function on CLKIN pin)
#pragma config WDTE = ON        // Watchdog Timer Enable (WDT enabled)
#pragma config PWRTE = ON       // Power-up Timer Enable (PWRT enabled)
#pragma config MCLRE = ON       // MCLR Pin Function Select (MCLR/VPP pin function is MCLR)
#pragma config CP = ON          // Flash Program Memory Code Protection (Program memory code protection is enabled)
#pragma config BOREN = ON       // Brown-out Reset Enable (Brown-out Reset enabled)
#pragma config CLKOUTEN = OFF   // Clock Out Enable (CLKOUT function is disabled)
#pragma config IESO = OFF       // Internal/External Switchover Mode (disabled)
#pragma config FCMEN = OFF      // Fail-Safe Clock Monitor Enable (disabled)

#include <xc.h>
#include "board.h"

void board_clock_init(void)
{
    OSCCONbits.SPLLEN = 1;
    OSCCONbits.IRCF = 0b1111;
    while (!OSCSTATbits.PLLRDY) {
    }
}
`],
      ['debug-remote.sh', `#!/bin/sh
# Debugs the gateway on the test board from this desk.
# The debugger talks through SSH, so no port is opened on the board.
set -eu

BOARD=\${1:?usage: debug-remote.sh user@board}

scp build/gatewayd "$BOARD:/tmp/gatewayd"

gdb-multiarch build/gatewayd \\
  -ex "target remote | ssh -T $BOARD gdbserver - /tmp/gatewayd --config /etc/gateway.conf"
`],
      ['grub', `# If you change this file, run 'update-grub' afterwards.
GRUB_DEFAULT=0
GRUB_TIMEOUT=5
GRUB_DISTRIBUTOR="Ticket machine"
GRUB_CMDLINE_LINUX_DEFAULT="quiet"
GRUB_CMDLINE_LINUX="console=tty0 console=ttyS0,115200"
GRUB_TERMINAL="console serial"
GRUB_SERIAL_COMMAND="serial --speed=115200 --unit=0 --word=8 --parity=no --stop=1"
`],
    ],
  },
  'colosseum-t-004': {
    bad: [
      ['weather_station.ino', `#include <WiFi.h>
#include <ArduinoOTA.h>
#include "secrets.h"
#include "sensors.h"

void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  while (WiFi.waitForConnectResult() != WL_CONNECTED) {
    delay(5000);
    ESP.restart();
  }

  ArduinoOTA.setHostname("weather-roof");
  ArduinoOTA.onStart([]() { Serial.println("update starts"); });
  ArduinoOTA.onEnd([]() { Serial.println("update done"); });
  ArduinoOTA.begin();

  sensorsBegin();
}

void loop() {
  ArduinoOTA.handle();
  sensorsLoop();
}
`, 18],
      ['sdkconfig.defaults', `# Energy meter, revision C
CONFIG_IDF_TARGET="esp32s3"
CONFIG_ESPTOOLPY_FLASHSIZE_8MB=y
CONFIG_PARTITION_TABLE_CUSTOM=y
CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="partitions.csv"
CONFIG_PARTITION_TABLE_OFFSET=0xF000

CONFIG_SECURE_BOOT=y
CONFIG_SECURE_BOOT_V2_ENABLED=y
CONFIG_SECURE_BOOT_SIGNING_KEY="secure_boot_signing_key.pem"

CONFIG_SECURE_FLASH_ENC_ENABLED=y
CONFIG_SECURE_FLASH_ENCRYPTION_MODE_DEVELOPMENT=y

CONFIG_NVS_ENCRYPTION=y
`, 13],
      ['Makefile', `BUILD   := build
MCUBOOT := ../bootloader/mcuboot
VERSION := 1.4.0

.PHONY: all signed flash clean

all: signed

$(BUILD)/zephyr/zephyr.bin:
	west build -b nrf52840dk/nrf52840 -d $(BUILD) app

signed: $(BUILD)/zephyr/zephyr.bin
	$(MCUBOOT)/scripts/imgtool.py sign \\
		--key $(MCUBOOT)/root-rsa-2048.pem \\
		--header-size 0x200 --align 8 --slot-size 0x67000 \\
		--version $(VERSION) \\
		$< $(BUILD)/app.signed.bin

flash: signed
	nrfjprog --program $(BUILD)/app.signed.bin --sectorerase --verify

clean:
	rm -rf $(BUILD)
`, 14],
      ['flash-tablet.sh', `#!/bin/sh
# Puts a fresh image on an order tablet.
set -e

cd "$(dirname "$0")/images"

fastboot flash boot boot.img
fastboot flash dtbo dtbo.img
fastboot --disable-verity --disable-verification flash vbmeta vbmeta.img
fastboot reboot fastboot
fastboot flash system system.img
fastboot -w
fastboot reboot
`, 9],
      ['update-bios.sh', `#!/bin/bash
# Writes a new coreboot image to the office boxes.
set -euo pipefail

ROM=\${1:?usage: update-bios.sh coreboot.rom}

flashrom -p internal -r "backup-$(date +%F).rom"
flashrom -p internal --wp-disable
flashrom -p internal --ifd -i bios -w "$ROM"

echo "New firmware written. Switch the machine off and on again."
`, 8],
      ['updater.cpp', `#include <ESP8266WiFi.h>
#include <ESP8266httpUpdate.h>
#include "version.h"

static const unsigned long CHECK_EVERY = 6UL * 60UL * 60UL * 1000UL;
static unsigned long lastCheck = 0;

void checkForUpdate() {
  if (millis() - lastCheck < CHECK_EVERY) return;
  lastCheck = millis();

  WiFiClient client;
  t_httpUpdate_return ret = ESPhttpUpdate.update(client, "http://fw.example.com/smart-plug/latest.bin", FW_VERSION);

  switch (ret) {
    case HTTP_UPDATE_FAILED:
      Serial.printf("update failed: %s\\n", ESPhttpUpdate.getLastErrorString().c_str());
      break;
    case HTTP_UPDATE_NO_UPDATES:
      Serial.println("already up to date");
      break;
    case HTTP_UPDATE_OK:
      break;
  }
}
`, 13],
      ['heating-valve.yaml', `esphome:
  name: heating-valve
  friendly_name: Heating valve

esp8266:
  board: d1_mini

wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password

logger:

api:
  encryption:
    key: !secret heating_valve__encryption_key

ota:
  - platform: esphome
    id: network_update

switch:
  - platform: gpio
    pin: D1
    id: valve
    name: Valve
`, 19],
    ],
    good: [
      ['weather_station.ino', `#include <WiFi.h>
#include <ArduinoOTA.h>
#include "secrets.h"
#include "sensors.h"

void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  while (WiFi.waitForConnectResult() != WL_CONNECTED) {
    delay(5000);
    ESP.restart();
  }

  ArduinoOTA.setHostname("weather-roof");
  ArduinoOTA.setPassword(OTA_PASSWORD);
  ArduinoOTA.onStart([]() { Serial.println("update starts"); });
  ArduinoOTA.onEnd([]() { Serial.println("update done"); });
  ArduinoOTA.begin();

  sensorsBegin();
}

void loop() {
  ArduinoOTA.handle();
  sensorsLoop();
}
`],
      ['sdkconfig.defaults', `# Energy meter, revision C
CONFIG_IDF_TARGET="esp32s3"
CONFIG_ESPTOOLPY_FLASHSIZE_8MB=y
CONFIG_PARTITION_TABLE_CUSTOM=y
CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="partitions.csv"
CONFIG_PARTITION_TABLE_OFFSET=0xF000

CONFIG_SECURE_BOOT=y
CONFIG_SECURE_BOOT_V2_ENABLED=y
CONFIG_SECURE_BOOT_SIGNING_KEY="secure_boot_signing_key.pem"
# CONFIG_SECURE_BOOT_INSECURE is not set

CONFIG_SECURE_FLASH_ENC_ENABLED=y
# CONFIG_SECURE_FLASH_ENCRYPTION_MODE_DEVELOPMENT is not set
CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y

CONFIG_NVS_ENCRYPTION=y
# CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP is not set
`],
      ['release.yml', `name: release

on:
  push:
    tags: ["v*"]

jobs:
  sign:
    runs-on: ubuntu-24.04
    environment: production
    steps:
      - uses: actions/checkout@v4
      - uses: actions/download-artifact@v4
        with:
          name: firmware
      - run: pip install imgtool==2.1.0
      - name: Sign with the company key
        env:
          SIGNING_KEY: \${{ secrets.MCUBOOT_SIGNING_KEY }}
        run: |
          umask 077
          printf '%s\\n' "$SIGNING_KEY" > "$RUNNER_TEMP/signing.pem"
          imgtool sign --key "$RUNNER_TEMP/signing.pem" \\
            --header-size 0x200 --align 8 --slot-size 0x67000 \\
            --version "\${GITHUB_REF_NAME#v}" \\
            zephyr.bin app.signed.bin
          rm -f "$RUNNER_TEMP/signing.pem"
      - uses: actions/upload-artifact@v4
        with:
          name: signed
          path: app.signed.bin
`],
      ['lock-bios.sh', `#!/bin/bash
# Run after every firmware change: closes the BIOS chip again and shows the result.
set -euo pipefail

flashrom -p internal --wp-list
flashrom -p internal --wp-range 0x000000,0x1000000
flashrom -p internal --wp-enable
flashrom -p internal --wp-status
`],
      ['heating-valve.yaml', `esphome:
  name: heating-valve
  friendly_name: Heating valve

esp8266:
  board: d1_mini

wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password

logger:

api:
  encryption:
    key: !secret heating_valve__encryption_key

ota:
  - platform: esphome
    encryption:

switch:
  - platform: gpio
    pin: D1
    id: valve
    name: Valve
`],
      ['ota.c', `#include "esp_crt_bundle.h"
#include "esp_https_ota.h"
#include "esp_log.h"
#include "ota.h"

static const char *TAG = "ota";

/* The download is encrypted, the server proves who it is, and secure boot checks the signature. */
esp_err_t ota_run(void)
{
    esp_http_client_config_t http = {
        .url = "https://fw.example.com/meter/latest.bin",
        .crt_bundle_attach = esp_crt_bundle_attach,
        .keep_alive_enable = true,
    };
    esp_https_ota_config_t ota = {
        .http_config = &http,
    };

    esp_err_t err = esp_https_ota(&ota);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "update failed: %s", esp_err_to_name(err));
        return err;
    }
    ESP_LOGI(TAG, "update written, restarting");
    esp_restart();
    return ESP_OK;
}
`],
    ],
  },
  'colosseum-t-005': {
    bad: [
      ['wifi.c', `#include <string.h>
#include "esp_log.h"
#include "esp_wifi.h"
#include "wifi.h"

static const char *TAG = "wifi";

esp_err_t wifi_join(const char *ssid, const char *password)
{
    wifi_config_t cfg = { 0 };

    strlcpy((char *)cfg.sta.ssid, ssid, sizeof(cfg.sta.ssid));
    strlcpy((char *)cfg.sta.password, password, sizeof(cfg.sta.password));

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &cfg));

    ESP_LOGI(TAG, "connecting to ap SSID:%s password:%s", ssid, password);
    return esp_wifi_connect();
}
`, 18],
      ['config_portal.ino', `#include <WiFi.h>
#include <WebServer.h>
#include <Preferences.h>

WebServer server(80);
Preferences prefs;

void handleSave() {
  String ssid = server.arg("ssid");
  String pass = server.arg("pass");

  Serial.print("New network: ");
  Serial.println(ssid);
  Serial.print("Password: ");
  Serial.println(pass);

  prefs.begin("wifi", false);
  prefs.putString("ssid", ssid);
  prefs.putString("pass", pass);
  prefs.end();

  server.send(200, "text/plain", "Saved. The device starts again.");
  delay(1000);
  ESP.restart();
}
`, 15],
      ['boot.py', `import network
import time

from config import WIFI_SSID, WIFI_PASSWORD

wlan = network.WLAN(network.STA_IF)
wlan.active(True)

if not wlan.isconnected():
    print("connecting to", WIFI_SSID, "with", WIFI_PASSWORD)
    wlan.connect(WIFI_SSID, WIFI_PASSWORD)
    for _ in range(20):
        if wlan.isconnected():
            break
        time.sleep(1)

print("network:", wlan.ifconfig())
`, 10],
      ['main.rs', `mod pump;

use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::prelude::Peripherals;
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use esp_idf_svc::wifi::{BlockingWifi, ClientConfiguration, Configuration, EspWifi};
use log::info;

const SSID: &str = env!("WIFI_SSID");
const PASSWORD: &str = env!("WIFI_PASS");

fn main() -> anyhow::Result<()> {
    esp_idf_svc::sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();

    let peripherals = Peripherals::take()?;
    let sys_loop = EspSystemEventLoop::take()?;
    let nvs = EspDefaultNvsPartition::take()?;
    let driver = EspWifi::new(peripherals.modem, sys_loop.clone(), Some(nvs))?;
    let mut wifi = BlockingWifi::wrap(driver, sys_loop)?;

    info!("joining {} with password {}", SSID, PASSWORD);
    wifi.set_configuration(&Configuration::Client(ClientConfiguration {
        ssid: SSID.try_into().unwrap(),
        password: PASSWORD.try_into().unwrap(),
        ..Default::default()
    }))?;
    wifi.start()?;
    wifi.connect()?;
    wifi.wait_netif_up()?;

    pump::run()
}
`, 22],
      ['prj.conf', `# Door sensor
CONFIG_BT=y
CONFIG_BT_PERIPHERAL=y
CONFIG_BT_SMP=y
CONFIG_BT_DEVICE_NAME="Door sensor"
CONFIG_BT_SETTINGS=y

CONFIG_SETTINGS=y
CONFIG_NVS=y
CONFIG_FLASH=y
CONFIG_FLASH_MAP=y

CONFIG_SERIAL=y
CONFIG_UART_CONSOLE=y
CONFIG_LOG=y
CONFIG_BT_LOG_SNIFFER_INFO=y
`, 16],
      ['S45hotspot', `#!/bin/sh
# Service hotspot of the vending machine
. /etc/default/hotspot

case "$1" in
  start)
    echo "Starting the service hotspot"
    echo "hotspot: $HOTSPOT_SSID  passphrase: $HOTSPOT_PASSPHRASE" > /dev/ttyS0
    hostapd -B /etc/hostapd/hostapd.conf
    dnsmasq -C /etc/dnsmasq.d/hotspot.conf
    ;;
  stop)
    killall dnsmasq hostapd
    ;;
  *)
    echo "usage: $0 {start|stop}"
    exit 1
    ;;
esac
`, 8],
      ['provisioning.c', `#include <stdio.h>
#include "aes_key_store.h"
#include "stm32l4xx_hal.h"

extern UART_HandleTypeDef huart2;

/* printf goes to the debug UART */
int __io_putchar(int ch)
{
    HAL_UART_Transmit(&huart2, (uint8_t *)&ch, 1, HAL_MAX_DELAY);
    return ch;
}

void provisioning_done(const uint8_t device_key[16])
{
    key_store_write(device_key, 16);

    printf("device key: ");
    for (int i = 0; i < 16; i++) {
        printf("%02x", device_key[i]);
    }
    printf("\\r\\n");
}
`, 20],
    ],
    good: [
      ['wifi.c', `#include <string.h>
#include "esp_log.h"
#include "esp_wifi.h"
#include "wifi.h"

static const char *TAG = "wifi";

esp_err_t wifi_join(const char *ssid, const char *password)
{
    wifi_config_t cfg = { 0 };

    strlcpy((char *)cfg.sta.ssid, ssid, sizeof(cfg.sta.ssid));
    strlcpy((char *)cfg.sta.password, password, sizeof(cfg.sta.password));

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &cfg));

    ESP_LOGI(TAG, "connecting to ap SSID:%s", ssid);
    if (password[0] == '\\0') {
        ESP_LOGW(TAG, "no password is set for this network");
    }
    return esp_wifi_connect();
}
`],
      ['setup_menu.ino', `#include <Preferences.h>
#include "password_hash.h"

Preferences prefs;

void askPassword() {
  Serial.println("Enter the new password:");
  while (!Serial.available()) delay(10);
  String password = Serial.readStringUntil('\\n');
  password.trim();

  if (password.length() < 12) {
    Serial.println("Password is too short, nothing was changed.");
    return;
  }

  prefs.begin("web", false);
  prefs.putString("hash", hashPassword(password));
  prefs.end();
  Serial.println("Password saved.");
}
`],
      ['boot.py', `import network
import time

from config import WIFI_SSID, WIFI_PASSWORD

wlan = network.WLAN(network.STA_IF)
wlan.active(True)

if not wlan.isconnected():
    print("connecting to", WIFI_SSID)
    wlan.connect(WIFI_SSID, WIFI_PASSWORD)
    for _ in range(20):
        if wlan.isconnected():
            break
        time.sleep(1)

print("network:", wlan.ifconfig())
`],
      ['prj.conf', `# Door sensor
CONFIG_BT=y
CONFIG_BT_PERIPHERAL=y
CONFIG_BT_SMP=y
CONFIG_BT_DEVICE_NAME="Door sensor"
CONFIG_BT_SETTINGS=y

CONFIG_SETTINGS=y
CONFIG_NVS=y
CONFIG_FLASH=y
CONFIG_FLASH_MAP=y

CONFIG_SERIAL=y
CONFIG_UART_CONSOLE=y
CONFIG_LOG=y
CONFIG_BT_LOG_LEVEL_WRN=y
# CONFIG_BT_LOG_SNIFFER_INFO is not set
`],
      ['S50sshd', `#!/bin/sh
# Starts the SSH server and shows the fingerprint, so the installer can compare it.

HOST_KEY=/etc/ssh/ssh_host_ed25519_key

case "$1" in
  start)
    [ -f "$HOST_KEY" ] || ssh-keygen -q -t ed25519 -N "" -f "$HOST_KEY"
    /usr/sbin/sshd
    echo "ssh host key fingerprint:" > /dev/console
    ssh-keygen -l -f "$HOST_KEY.pub" > /dev/console
    ;;
  stop)
    killall sshd
    ;;
esac
`],
      ['identity.c', `#include <stdio.h>
#include "identity.h"

/* The label printer on the serial line prints the public half on the sticker. */
void identity_print(const identity_t *id)
{
    printf("serial number: %s\\r\\n", id->serial);
    printf("public key: ");
    for (size_t i = 0; i < sizeof(id->public_key); i++) {
        printf("%02x", id->public_key[i]);
    }
    printf("\\r\\n");
}
`],
    ],
  },
  'colosseum-t-006': {
    bad: [
      ['inittab', `# /etc/inittab for BusyBox init

::sysinit:/bin/mount -t proc proc /proc
::sysinit:/bin/mount -o remount,rw /
::sysinit:/bin/mkdir -p /dev/pts /dev/shm
::sysinit:/bin/mount -a
::sysinit:/bin/hostname -F /etc/hostname
# now run any rc scripts
::sysinit:/etc/init.d/rcS

# Serial port on the board
ttyS0::respawn:-/bin/sh

# Stuff to do for the 3-finger salute
::ctrlaltdel:/sbin/reboot

# Stuff to do before rebooting
::shutdown:/etc/init.d/rcK
::shutdown:/sbin/swapoff -a
::shutdown:/bin/umount -a -r
`, 12],
      ['autologin.conf', `# /etc/systemd/system/serial-getty@ttyS0.service.d/autologin.conf
[Service]
ExecStart=
ExecStart=-/sbin/agetty --autologin root --keep-baud 115200,57600,38400,9600 %I $TERM
Type=idle
`, 4],
      ['local.conf', `MACHINE ??= "beaglebone-yocto"
DISTRO ?= "poky"
PACKAGE_CLASSES ?= "package_ipk"
SDKMACHINE ?= "x86_64"

EXTRA_IMAGE_FEATURES ?= "debug-tweaks"
IMAGE_INSTALL:append = " openssh gatewayd"

USER_CLASSES ?= "buildstats"
PATCHRESOLVE = "noop"

BB_DISKMON_DIRS ??= "\\
    STOPTASKS,\${TMPDIR},1G,100K \\
    STOPTASKS,\${DL_DIR},1G,100K \\
    HALT,\${TMPDIR},100M,1K"

CONF_VERSION = "2"
`, 6],
      ['system', `config system
	option hostname 'gate-router'
	option timezone 'CET-1CEST,M3.5.0,M10.5.0/3'
	option zonename 'Europe/Berlin'
	option ttylogin '0'
	option log_size '128'
	option urandom_seed '0'

config timeserver 'ntp'
	option enabled '1'
	option enable_server '0'
	list server 'ntp1.example.com'
	list server 'ntp2.example.com'
`, 5],
      ['sw-office-01.cfg', `version 15.2
service timestamps log datetime msec
service password-encryption
hostname sw-office-01
!
username netadmin privilege 15 secret 9 <removed>
!
interface Vlan10
 ip address 192.0.2.5 255.255.255.0
 no shutdown
!
ip ssh version 2
!
line con 0
 exec-timeout 0 0
 privilege level 15
 no login
line vty 0 4
 login local
 transport input ssh
!
end
`, 17],
      ['ser2net.yaml', `%YAML 1.1
---
define: &banner \\r\\nser2net port \\p device \\d [\\B]\\r\\n\\r\\n

connection: &pump-controller
  accepter: telnet(rfc2217),tcp,3001
  enable: on
  options:
    banner: *banner
    kickolduser: true
    telnet-brk-on-sync: true
  connector: serialdev,/dev/ttyUSB0,115200n81,local
`, 6],
      ['uEnv.txt', `fdtfile=am335x-boneblack.dtb
loadaddr=0x82000000
fdtaddr=0x88000000
bootargs=console=ttyS0,115200n8 root=/dev/mmcblk0p2 ro rootfstype=ext4 rootwait init=/bin/sh
uenvcmd=load mmc 0:1 \${loadaddr} zImage; load mmc 0:1 \${fdtaddr} \${fdtfile}; bootz \${loadaddr} - \${fdtaddr}
`, 4],
    ],
    good: [
      ['inittab', `# /etc/inittab for BusyBox init

::sysinit:/bin/mount -t proc proc /proc
::sysinit:/bin/mount -o remount,rw /
::sysinit:/bin/mkdir -p /dev/pts /dev/shm
::sysinit:/bin/mount -a
::sysinit:/bin/hostname -F /etc/hostname
# now run any rc scripts
::sysinit:/etc/init.d/rcS

# Serial port on the board
ttyS0::respawn:/sbin/getty -L ttyS0 115200 vt100

# Stuff to do for the 3-finger salute
::ctrlaltdel:/sbin/reboot

# Stuff to do before rebooting
::shutdown:/etc/init.d/rcK
::shutdown:/sbin/swapoff -a
::shutdown:/bin/umount -a -r
`],
      ['site.conf', `# Release image. The developer image sets debug-tweaks in its own local.conf.
MACHINE ??= "beaglebone-yocto"
DISTRO ?= "poky"
PACKAGE_CLASSES ?= "package_ipk"

EXTRA_IMAGE_FEATURES ?= "read-only-rootfs"
IMAGE_INSTALL:append = " openssh gatewayd"

INHERIT += "extrausers"
EXTRA_USERS_PARAMS = "\\
    usermod -L root; \\
    useradd -m -G dialout -s /bin/sh service; \\
    "

CONF_VERSION = "2"
`],
      ['system', `config system
	option hostname 'gate-router'
	option timezone 'CET-1CEST,M3.5.0,M10.5.0/3'
	option zonename 'Europe/Berlin'
	option ttylogin '1'
	option log_size '128'
	option urandom_seed '0'

config timeserver 'ntp'
	option enabled '1'
	option enable_server '0'
	list server 'ntp1.example.com'
	list server 'ntp2.example.com'
`],
      ['sw-office-01.cfg', `version 15.2
service timestamps log datetime msec
service password-encryption
hostname sw-office-01
!
username netadmin privilege 15 secret 9 <removed>
!
interface Vlan10
 ip address 192.0.2.5 255.255.255.0
 no shutdown
!
ip ssh version 2
!
line con 0
 exec-timeout 5 0
 login local
line vty 0 4
 login local
 transport input ssh
!
end
`],
      ['ser2net.yaml', `%YAML 1.1
---
define: &banner \\r\\nser2net port \\p device \\d [\\B]\\r\\n\\r\\n

# Only for the logger on this computer. From elsewhere: ssh -L 3001:localhost:3001
connection: &pump-controller
  accepter: tcp,localhost,3001
  enable: on
  options:
    banner: *banner
    kickolduser: true
  connector: serialdev,/dev/ttyUSB0,115200n81,local
`],
      ['override.conf', `# /etc/systemd/system/serial-getty@ttyS0.service.d/override.conf
[Service]
ExecStart=
ExecStart=-/sbin/agetty -o '-p -- \\\\u' --keep-baud 115200,57600,38400,9600 %I $TERM
Type=idle
`],
    ],
  },
  'colosseum-t-008': {
    bad: [
      ['usbguard-daemon.conf', `RuleFile=/etc/usbguard/rules.conf
RuleFolder=/etc/usbguard/rules.d/

# Too many calls from the workshop about blocked sticks
ImplicitPolicyTarget=allow

PresentDevicePolicy=apply-policy
PresentControllerPolicy=keep
InsertedDevicePolicy=apply-policy
AuthorizedDefault=none
RestoreControllerDeviceState=false
DeviceManagerBackend=uevent

IPCAllowedUsers=root
IPCAllowedGroups=
IPCAccessControlFiles=/etc/usbguard/IPCAccessControl.d/

DeviceRulesWithPort=false
AuditBackend=FileAudit
AuditFilePath=/var/log/usbguard/usbguard-audit.log
HidePII=false
`, 5],
      ['grub', `# If you change this file, run 'update-grub' afterwards to update
# /boot/grub/grub.cfg.
GRUB_DEFAULT=0
GRUB_TIMEOUT_STYLE=hidden
GRUB_TIMEOUT=0
GRUB_DISTRIBUTOR=\`lsb_release -i -s 2> /dev/null || echo Debian\`
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash usbcore.authorized_default=1"
GRUB_CMDLINE_LINUX=""
GRUB_DISABLE_RECOVERY="true"
`, 7],
      ['99-usb-authorize.rules', `# Serial adapters get a fixed name
SUBSYSTEM=="tty", ATTRS{idVendor}=="0403", ATTRS{idProduct}=="6001", SYMLINK+="ttyMeter"

# Every USB device may start, whatever the controller says
ACTION=="add", SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ATTR{authorized}="1"
`, 5],
      ['enable-usb-storage.ps1', `#Requires -RunAsAdministrator
# Gives the workshop laptops their USB sticks back.

Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR' -Name 'Start' -Value 3 -Type DWord

$sticks = Get-PnpDevice -Class 'DiskDrive' -ErrorAction SilentlyContinue |
    Where-Object { $_.InstanceId -like 'USBSTOR\\*' }

Write-Host "USB storage is available again on $env:COMPUTERNAME ($($sticks.Count) stick(s) connected)."
`, 4],
      ['usb-accessories.mobileconfig', `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadType</key>
			<string>com.apple.applicationaccess</string>
			<key>PayloadIdentifier</key>
			<string>com.example.mac.restrictions</string>
			<key>PayloadUUID</key>
			<string>00000000-0000-4000-8000-000000000101</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
			<key>allowUSBRestrictedMode</key>
			<false/>
		</dict>
	</array>
	<key>PayloadDisplayName</key>
	<string>Accessories without questions</string>
	<key>PayloadIdentifier</key>
	<string>com.example.mac.accessories</string>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>00000000-0000-4000-8000-000000000100</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`, 16],
      ['00-reception', `# /etc/dconf/db/local.d/00-reception
[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0

[org/gnome/desktop/session]
idle-delay=uint32 300

[org/gnome/desktop/privacy]
remember-recent-files=false
usb-protection=false
`, 11],
      ['interfaces', `# This file describes the network interfaces available on your system
# and how to activate them. For more information, see interfaces(5).

source /etc/network/interfaces.d/*

auto lo
iface lo inet loopback

auto eno1
iface eno1 inet dhcp

# USB network adapters
allow-hotplug usb0
iface usb0 inet dhcp
`, 13],
    ],
    good: [
      ['usbguard-daemon.conf', `RuleFile=/etc/usbguard/rules.conf
RuleFolder=/etc/usbguard/rules.d/

# allow, block or reject: what happens to a device without a rule
ImplicitPolicyTarget=block

PresentDevicePolicy=apply-policy
PresentControllerPolicy=keep
InsertedDevicePolicy=apply-policy
AuthorizedDefault=none
RestoreControllerDeviceState=false
DeviceManagerBackend=uevent

IPCAllowedUsers=root
IPCAllowedGroups=
IPCAccessControlFiles=/etc/usbguard/IPCAccessControl.d/

DeviceRulesWithPort=false
AuditBackend=FileAudit
AuditFilePath=/var/log/usbguard/usbguard-audit.log
HidePII=false
`],
      ['lock-usb.sh', `#!/bin/sh
# Kiosk: devices that are plugged in after the start stay switched off.
set -eu

for host in /sys/bus/usb/devices/usb*; do
    echo 0 > "$host/authorized_default"
done

logger -t kiosk "new USB devices are blocked"
`],
      ['70-badge-printer.rules', `# The kiosk starts with authorized_default=0, so nothing works on a USB socket by itself.
# Only the badge printer in the locked cabinet may start.
ACTION=="add", SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ATTR{idVendor}=="1209", ATTR{idProduct}=="c0de", ATTR{serial}=="BP-000417", ATTR{authorized}="1"

# A fixed name for the print service
SUBSYSTEM=="usbmisc", ATTRS{idVendor}=="1209", ATTRS{idProduct}=="c0de", SYMLINK+="badge-printer", MODE="0660", GROUP="lp"
`],
      ['block-usb-storage.ps1', `#Requires -RunAsAdministrator
# USB sticks stay off on the reception computers. Keyboards and scanners keep working.

Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR' -Name 'Start' -Value 4 -Type DWord

$start = (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR').Start
if ($start -ne 4) {
    throw "USB storage is still on (Start = $start)"
}
Write-Host "USB storage is blocked on $env:COMPUTERNAME"
`],
      ['usb-accessories.mobileconfig', `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadType</key>
			<string>com.apple.applicationaccess</string>
			<key>PayloadIdentifier</key>
			<string>com.example.mac.restrictions</string>
			<key>PayloadUUID</key>
			<string>00000000-0000-4000-8000-000000000101</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
			<key>allowUSBRestrictedMode</key>
			<true/>
			<key>allowUniversalControl</key>
			<false/>
		</dict>
	</array>
	<key>PayloadDisplayName</key>
	<string>Accessories only after a question</string>
	<key>PayloadIdentifier</key>
	<string>com.example.mac.accessories</string>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>00000000-0000-4000-8000-000000000100</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`],
      ['interfaces', `# This file describes the network interfaces available on your system
# and how to activate them. For more information, see interfaces(5).

source /etc/network/interfaces.d/*

# The loopback network interface
auto lo
iface lo inet loopback

# The primary network interface, on the main board
allow-hotplug eno1
iface eno1 inet dhcp
`],
    ],
  },
  'colosseum-t-009': {
    bad: [
      ['autoplay.reg', `Windows Registry Editor Version 5.00

; Photo shop computers: the import starts as soon as a card goes in
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer]
"NoDriveTypeAutoRun"=dword:00000000
"NoInternetOpenWith"=dword:00000001

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\System]
"EnableSmartScreen"=dword:00000001
"ShellSmartScreenLevel"="Block"
`, 5],
      ['usbmount.conf', `# Configuration file for the usbmount package, which mounts removable
# storage devices when they are plugged in and unmounts them when they
# are removed.

# Change to zero to disable usbmount
ENABLED=1

MOUNTPOINTS="/media/usb0 /media/usb1 /media/usb2 /media/usb3"

# Filesystem types: removable storage devices are only mounted if they
# contain a filesystem type which is in this list.
FILESYSTEMS="vfat ext2 ext3 ext4 hfsplus ntfs exfat"

# Mount options: Options passed to the mount command with the -o flag.
MOUNTOPTIONS="sync,nodev,noatime,nodiratime"

FS_MOUNTOPTIONS="-fstype=vfat,gid=users,dmask=0007,fmask=0007"

VERBOSE=no
`, 15],
      ['on-usb-stick.sh', `#!/bin/sh
# Started by udev with the new partition, for example /dev/sdb1.
# The service people bring their updates on a stick.

DEV="$1"
MNT=/mnt/usb

mkdir -p "$MNT"
mount -o ro "$DEV" "$MNT" || exit 1

if [ -f "$MNT/update.sh" ]; then
    logger -t usb-update "update found on $DEV"
    sh "$MNT/update.sh"
fi

umount "$MNT"
`, 13],
      ['00-media-handling', `# /etc/dconf/db/local.d/00-media-handling
# Reading room: visitors see their own files at once
[org/gnome/desktop/media-handling]
automount-open=true
autorun-never=true

[org/gnome/desktop/background]
picture-uri='file:///usr/share/backgrounds/reading-room.jpg'
picture-options='zoom'

[org/gnome/desktop/lockdown]
disable-command-line=true
disable-printing=true
`, 4],
      ['autorun.inf', `[autorun]
label=Product catalogue 2026
icon=catalogue.ico
open=start.exe
action=Open the product catalogue
`, 4],
      ['rules.conf', `# Devices inside the case
allow id 1d6b:0002 serial "0000:00:14.0" name "xHCI Host Controller" with-interface 09:00:00
allow id 1d6b:0003 serial "0000:00:14.0" name "xHCI Host Controller" with-interface 09:00:00

# The reception uses whatever keyboard and mouse is at hand
allow with-interface one-of { 03:00:01 03:01:01 03:01:02 }

# No sticks, no phones
reject with-interface one-of { 08:*:* 06:*:* }
`, 6],
      ['make_catalogue_stick.py', `"""Copies the product catalogue to a USB stick for the trade fair."""
import shutil
import sys
from pathlib import Path


def write_stick(drive: Path, catalogue: Path) -> None:
    for item in catalogue.iterdir():
        target = drive / item.name
        if item.is_dir():
            shutil.copytree(item, target, dirs_exist_ok=True)
        else:
            shutil.copy2(item, target)

    (drive / "autorun.inf").write_text("[autorun]\\nopen=start.exe\\nicon=catalogue.ico\\n")


if __name__ == "__main__":
    write_stick(Path(sys.argv[1]), Path("dist/catalogue"))
    print("stick is ready")
`, 15],
    ],
    good: [
      ['disable-autoplay.reg', `Windows Registry Editor Version 5.00

; Nothing starts by itself, on no kind of drive
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer]
"NoDriveTypeAutoRun"=dword:000000ff
"NoAutorun"=dword:00000001

[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\AutoplayHandlers]
"DisableAutoplay"=dword:00000001
`],
      ['usbmount.conf', `# Configuration file for the usbmount package, which mounts removable
# storage devices when they are plugged in and unmounts them when they
# are removed.

# Change to zero to disable usbmount
ENABLED=1

MOUNTPOINTS="/media/usb0 /media/usb1 /media/usb2 /media/usb3"

# Filesystem types: removable storage devices are only mounted if they
# contain a filesystem type which is in this list.
FILESYSTEMS="vfat ext2 ext3 ext4 hfsplus ntfs exfat"

# Mount options: Options passed to the mount command with the -o flag.
MOUNTOPTIONS="sync,noexec,nosuid,nodev,noatime,nodiratime"

FS_MOUNTOPTIONS="-fstype=vfat,gid=users,dmask=0007,fmask=0117"

VERBOSE=no
`],
      ['00-media-handling', `# /etc/dconf/db/local.d/00-media-handling
[org/gnome/desktop/media-handling]
automount=false
automount-open=false
autorun-never=true

[org/gnome/desktop/background]
picture-uri='file:///usr/share/backgrounds/reading-room.jpg'
picture-options='zoom'

[org/gnome/desktop/lockdown]
disable-command-line=true
disable-printing=true
`],
      ['rules.conf', `# Devices inside the case
allow id 1d6b:0002 serial "0000:00:14.0" name "xHCI Host Controller" with-interface 09:00:00
allow id 1d6b:0003 serial "0000:00:14.0" name "xHCI Host Controller" with-interface 09:00:00

# The one keyboard of the reception, and only in its own socket
allow id 1209:4b42 serial "KB-000231" name "USB Keyboard" via-port "1-4" with-interface { 03:01:01 03:00:00 } if !allowed-matches(with-interface one-of { 03:00:01 03:01:01 })

# Every other keyboard, stick or phone
reject with-interface one-of { 03:*:* 08:*:* 06:*:* }
`],
      ['check_stick.py', `"""Looks at a visitor's stick before it goes to the presentation computer."""
import sys
from pathlib import Path

BAD_NAMES = {"autorun.inf", "desktop.ini"}
BAD_ENDINGS = {".exe", ".lnk", ".scr", ".bat"}


def suspicious(drive: Path) -> list[Path]:
    found = []
    for item in drive.rglob("*"):
        if item.name.lower() in BAD_NAMES or item.suffix.lower() in BAD_ENDINGS:
            found.append(item)
    return found


if __name__ == "__main__":
    hits = suspicious(Path(sys.argv[1]))
    for hit in hits:
        print("do not use:", hit)
    sys.exit(1 if hits else 0)
`],
      ['slider.js', `import Swiper from 'swiper/bundle';
import 'swiper/css/bundle';

// Home page: the pictures change by themselves until somebody touches them.
const slider = new Swiper('.home-slider', {
  loop: true,
  autoplay: {
    delay: 5000,
    disableOnInteraction: true,
  },
  pagination: { el: '.swiper-pagination', clickable: true },
});

const film = document.querySelector('.home-film');
film.muted = true;
film.autoplay = true;
film.addEventListener('ended', () => slider.slideNext());
`],
    ],
  },
  'colosseum-t-010': {
    bad: [
      ['managed_policies.json', `{
  "BrowserSignin": 0,
  "PasswordManagerEnabled": false,
  "SafeBrowsingProtectionLevel": 1,
  "ProxySettings": {
    "ProxyMode": "auto_detect"
  },
  "HomepageLocation": "https://start.corp.example/",
  "HomepageIsNewTabPage": false,
  "ExtensionInstallBlocklist": ["*"]
}
`, 6],
      ['setup-mac.sh', `#!/bin/zsh
# First steps on a new office Mac
set -e

scutil --set ComputerName "mac-$1"
scutil --set HostName "mac-$1.corp.example"

networksetup -setdnsservers Wi-Fi 192.0.2.53 192.0.2.54
networksetup -setsearchdomains Wi-Fi corp.example
networksetup -setproxyautodiscovery Wi-Fi on

defaults write com.apple.screensaver askForPassword -int 1
defaults write com.apple.screensaver askForPasswordDelay -int 0
softwareupdate --schedule on
`, 10],
      ['autoconfig.cfg', `// First line is ignored by the browser
lockPref("app.update.auto", true);
lockPref("network.proxy.type", 2);
lockPref("network.proxy.autoconfig_url", "http://proxy.corp.example/proxy.pac");
lockPref("network.proxy.no_proxies_on", "localhost, .corp.example");
lockPref("browser.startup.homepage", "https://start.corp.example/");
lockPref("browser.startup.page", 1);
lockPref("security.tls.version.min", 3);
`, 4],
      ['policies.json', `{
  "policies": {
    "DisableTelemetry": true,
    "DisableFirefoxStudies": true,
    "Homepage": {
      "URL": "http://intranet.corp.example/",
      "Locked": true,
      "StartPage": "homepage-locked"
    },
    "OfferToSaveLogins": false,
    "Proxy": {
      "Mode": "none",
      "Locked": true
    }
  }
}
`, 6],
      ['settings.py', `from pathlib import Path

import environ

env = environ.Env()
BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = env("DJANGO_SECRET_KEY")
DEBUG = False
ALLOWED_HOSTS = ["orders.corp.example"]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]

SESSION_COOKIE_AGE = 60 * 60 * 24 * 14
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = False
CSRF_COOKIE_SECURE = True

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "static"
`, 21],
      ['login.php', `<?php
declare(strict_types=1);

require __DIR__ . '/bootstrap.php';

$user = $users->findByMail($_POST['mail'] ?? '');

if ($user === null || !password_verify($_POST['password'] ?? '', $user->passwordHash)) {
    http_response_code(401);
    exit('Wrong mail address or password');
}

$token = bin2hex(random_bytes(32));
$sessions->store(hash('sha256', $token), $user->id, new DateTimeImmutable('+14 days'));

setcookie('session', $token, time() + 14 * 86400, '/');

header('Location: /orders');
`, 16],
      ['assistant.reg', `Windows Registry Editor Version 5.00

; Meeting room computers: the assistant should answer without a log-in
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppPrivacy]
"LetAppsActivateWithVoice"=dword:00000001
"LetAppsActivateWithVoiceAboveLock"=dword:00000001

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\Personalization]
"NoLockScreenSlideshow"=dword:00000001
"NoLockScreenCamera"=dword:00000001
`, 6],
    ],
    good: [
      ['managed_policies.json', `{
  "BrowserSignin": 0,
  "PasswordManagerEnabled": false,
  "SafeBrowsingProtectionLevel": 1,
  "ProxySettings": {
    "ProxyMode": "pac_script",
    "ProxyPacUrl": "https://proxy.corp.example/proxy.pac",
    "ProxyPacMandatory": true
  },
  "HomepageLocation": "https://start.corp.example/",
  "HomepageIsNewTabPage": false,
  "ExtensionInstallBlocklist": ["*"]
}
`],
      ['setup-mac.sh', `#!/bin/zsh
# First steps on a new office Mac
set -e

scutil --set ComputerName "mac-$1"
scutil --set HostName "mac-$1.corp.example"

networksetup -setdnsservers Wi-Fi 192.0.2.53 192.0.2.54
networksetup -setsearchdomains Wi-Fi corp.example
networksetup -setproxyautodiscovery Wi-Fi off
networksetup -setautoproxyurl Wi-Fi https://proxy.corp.example/proxy.pac

defaults write com.apple.screensaver askForPassword -int 1
defaults write com.apple.screensaver askForPasswordDelay -int 0
softwareupdate --schedule on
`],
      ['server.js', `import express from 'express';
import session from 'express-session';
import { createStore } from './session-store.js';
import { orders } from './orders.js';

const app = express();
app.set('trust proxy', 1);

app.use(session({
  name: '__Host-session',
  secret: process.env.SESSION_SECRET,
  store: createStore(),
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: true, sameSite: 'lax', maxAge: 1000 * 60 * 60 * 8 },
}));

app.use('/orders', orders);
app.listen(3000, '127.0.0.1');
`],
      ['theme.php', `<?php
declare(strict_types=1);

// Remembers how the visitor likes the page. Nothing here says who the visitor is.
$themes = ['light', 'dark', 'contrast'];
$theme = $_GET['theme'] ?? 'light';

if (!in_array($theme, $themes, true)) {
    $theme = 'light';
}

setcookie('theme', $theme, time() + 365 * 86400, '/');

header('Location: /');
`],
      ['assistant.reg', `Windows Registry Editor Version 5.00

; 1 = always allowed, 2 = never allowed
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppPrivacy]
"LetAppsActivateWithVoiceAboveLock"=dword:00000002

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\System]
"DontDisplayNetworkSelectionUI"=dword:00000001
"DisableLockScreenAppNotifications"=dword:00000001
`],
      ['settings.py', `from pathlib import Path

import environ

env = environ.Env()
BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = env("DJANGO_SECRET_KEY")
DEBUG = False
ALLOWED_HOSTS = ["orders.corp.example"]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]

SESSION_COOKIE_AGE = 60 * 60 * 8
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_SSL_REDIRECT = True

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "static"
`],
    ],
  },
  'colosseum-t-011': {
    bad: [
      ['garage_tag.ino', `#include <rdm6300.h>

#define RDM6300_RX_PIN 4
#define GARAGE_RELAY   5

const uint32_t FAMILY_TAGS[] = { 7616525, 7616611, 3195103 };

Rdm6300 rdm6300;

void setup() {
  pinMode(GARAGE_RELAY, OUTPUT);
  digitalWrite(GARAGE_RELAY, LOW);
  rdm6300.begin(RDM6300_RX_PIN);
}

void loop() {
  uint32_t tag = rdm6300.get_new_tag_id();

  if (tag) {
    for (uint32_t known : FAMILY_TAGS) {
      if (known == tag) {
        digitalWrite(GARAGE_RELAY, HIGH);
        delay(500);
        digitalWrite(GARAGE_RELAY, LOW);
      }
    }
  }
  delay(10);
}
`, 21],
      ['door_controller.cpp', `#include <Arduino.h>
#include <Wiegand.h>
#include "door.h"
#include "staff.h"

static WIEGAND wg;

void doorControllerBegin()
{
    wg.begin(PIN_D0, PIN_D1);
}

void doorControllerLoop()
{
    if (!wg.available() || wg.getWiegandType() != 26) {
        return;
    }

    unsigned long code = wg.getCode();
    uint8_t facility = (code >> 16) & 0xFF;
    uint16_t cardNumber = code & 0xFFFF;

    if (facility == SITE_FACILITY_CODE && staffHasCard(cardNumber)) {
        doorOpen(4000);
        logEntry(cardNumber);
    }
}
`, 23],
      ['entrance.py', `"""Side entrance of the club house: a 125 kHz reader on the serial port and a door relay."""
import time

import RPi.GPIO as GPIO
import serial

DOOR = 17
ALLOWED = {"0A00316C5D", "0A0031A2F1", "0A0032007E"}

GPIO.setmode(GPIO.BCM)
GPIO.setup(DOOR, GPIO.OUT, initial=GPIO.LOW)

with serial.Serial("/dev/serial0", 9600, timeout=1) as reader:
    while True:
        frame = reader.read_until(b"\\x03")
        if len(frame) != 14 or frame[0] != 0x02:
            continue
        tag = frame[1:11].decode("ascii")
        if tag in ALLOWED:
            GPIO.output(DOOR, GPIO.HIGH)
            time.sleep(3)
            GPIO.output(DOOR, GPIO.LOW)
`, 19],
      ['garden-gate.yaml', `esphome:
  name: garden-gate
  friendly_name: Garden gate

esp32:
  board: esp32dev

output:
  - platform: gpio
    id: gate_strike
    pin: GPIO26

lock:
  - platform: output
    id: gate_lock
    name: Garden gate
    output: gate_strike

wiegand:
  - id: gate_reader
    d0: GPIO4
    d1: GPIO5
    on_tag:
      - if:
          condition:
            lambda: 'return x == "8912345" || x == "8912399";'
          then:
            - lock.unlock: gate_lock
            - delay: 5s
            - lock.lock: gate_lock
`, 26],
      ['esp-rfid-settings.json', `{
  "command": "configfile",
  "hardware": {
    "readertype": 1,
    "wgd0pin": 4,
    "wgd1pin": 5,
    "rtype": 1,
    "ltype": 0,
    "rpin": 13,
    "rtime": 400,
    "doorname": "Back door",
    "beeperpin": 255,
    "openlockpin": 255,
    "doorbellpin": 255,
    "useridstoragemode": "decimal",
    "requirepincodeafterrfid": 0,
    "allowpincodeonly": 0,
    "removeparitybits": 1,
    "maxOpenDoorTime": 0
  },
  "ntp": {
    "server": "ntp.example.com",
    "interval": 30
  }
}
`, 16],
    ],
    good: [
      ['cattle_scale.ino', `#include <SD.h>
#include <HX711.h>
#include <rdm6300.h>

#define RDM6300_RX_PIN 4
#define SD_CS          10

Rdm6300 rdm6300;
HX711 scale;

void setup() {
  SD.begin(SD_CS);
  scale.begin(2, 3);
  scale.set_scale(2280.f);
  scale.tare();
  rdm6300.begin(RDM6300_RX_PIN);
}

// One line per animal: the tag in the collar and the weight.
void loop() {
  uint32_t tag = rdm6300.get_new_tag_id();
  if (!tag) return;

  File log = SD.open("weights.csv", FILE_WRITE);
  if (log) {
    log.print(tag);
    log.print(';');
    log.println(scale.get_units(10), 1);
    log.close();
  }
}
`],
      ['door_controller.cpp', `#include <Arduino.h>
#include <Wiegand.h>
#include "door.h"
#include "pin_pad.h"
#include "staff.h"

static WIEGAND wg;

/* The card only says who stands there. The door opens after the personal PIN. */
void doorControllerLoop()
{
    if (!wg.available() || wg.getWiegandType() != 26) {
        return;
    }

    uint16_t cardNumber = wg.getCode() & 0xFFFF;
    if (staffIsLockedOut(cardNumber)) {
        return;
    }

    char pin[7];
    if (!pinPadRead(pin, sizeof(pin), 10000)) {
        return;
    }
    if (!staffPinIsCorrect(cardNumber, pin)) {
        staffCountWrongPin(cardNumber);
        return;
    }
    doorOpen(4000);
    logEntry(cardNumber);
}
`],
      ['time_clock.py', `"""Writes down who came at what time. The 125 kHz reader types like a keyboard."""
import csv
import datetime

from evdev import InputDevice, categorize, ecodes

DEVICE = "/dev/input/by-id/usb-card-reader-event-kbd"


def read_numbers(device):
    digits = ""
    for event in device.read_loop():
        if event.type != ecodes.EV_KEY:
            continue
        key = categorize(event)
        if key.keystate != key.key_down:
            continue
        if key.keycode == "KEY_ENTER":
            yield digits
            digits = ""
        elif key.keycode.startswith("KEY_"):
            digits += key.keycode[4:]


with open("arrivals.csv", "a", newline="") as file:
    writer = csv.writer(file)
    for number in read_numbers(InputDevice(DEVICE)):
        writer.writerow([datetime.datetime.now().isoformat(timespec="seconds"), number])
        file.flush()
`],
      ['story-box.yaml', `esphome:
  name: story-box
  friendly_name: Story box

esp32:
  board: esp32dev

uart:
  rx_pin: GPIO16
  baud_rate: 9600

# A wooden animal on the box starts its story.
rdm6300:
  on_tag:
    then:
      - homeassistant.tag_scanned: !lambda 'return to_string(x);'

light:
  - platform: status_led
    name: Story box light
    pin: GPIO2
`],
      ['esp-rfid-settings.json', `{
  "command": "configfile",
  "hardware": {
    "readertype": 1,
    "wgd0pin": 4,
    "wgd1pin": 5,
    "rtype": 1,
    "ltype": 0,
    "rpin": 13,
    "rtime": 400,
    "doorname": "Back door",
    "beeperpin": 255,
    "openlockpin": 255,
    "doorbellpin": 255,
    "useridstoragemode": "decimal",
    "requirepincodeafterrfid": 1,
    "allowpincodeonly": 0,
    "removeparitybits": 1,
    "maxOpenDoorTime": 0
  },
  "ntp": {
    "server": "ntp.example.com",
    "interval": 30
  }
}
`],
    ],
  },
  'colosseum-t-012': {
    bad: [
      ['apduservice.xml', `<?xml version="1.0" encoding="utf-8"?>
<host-apdu-service xmlns:android="http://schemas.android.com/apk/res/android"
    android:description="@string/office_key_description"
    android:requireDeviceUnlock="false"
    android:apduServiceBanner="@drawable/office_key_banner">
    <aid-group
        android:category="other"
        android:description="@string/office_key_aids">
        <aid-filter android:name="F0010203040506" />
    </aid-group>
</host-apdu-service>
`, 4],
      ['RemoteCardService.kt', `package org.example.sharedcard

import android.nfc.cardemulation.HostApduService
import android.os.Bundle
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString

/** The travel card stays at home in the reader, the family uses it with their phones. */
class RemoteCardService : HostApduService() {

    private var home: WebSocket? = null

    override fun onCreate() {
        super.onCreate()
        val request = Request.Builder().url("wss://card.example.com/reader").build()
        home = OkHttpClient().newWebSocket(request, object : WebSocketListener() {
            override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                sendResponseApdu(bytes.toByteArray())
            }
        })
    }

    override fun processCommandApdu(commandApdu: ByteArray, extras: Bundle?): ByteArray? {
        home?.send(commandApdu.toByteString())
        return null
    }

    override fun onDeactivated(reason: Int) = Unit
}
`, 28],
      ['share_reader.py', `"""Lets the other branch office use the card in the reader on this desk."""
import socket

from smartcard.System import readers

card = readers()[0].createConnection()
card.connect()

with socket.create_server(("0.0.0.0", 9123)) as server:
    while True:
        client, address = server.accept()
        print("connected:", address[0])
        with client:
            while apdu := client.recv(262):
                data, sw1, sw2 = card.transmit(list(apdu))
                client.sendall(bytes(data) + bytes((sw1, sw2)))
`, 15],
      ['ble_lock.ino', `#include <BLEDevice.h>
#include <BLEScan.h>

#define LOCK_PIN     13
#define UNLOCK_RSSI -62

static const char *OWNER_PHONE = "02:00:00:00:00:01";
static unsigned long openedAt = 0;

class PhoneWatcher : public BLEAdvertisedDeviceCallbacks {
  void onResult(BLEAdvertisedDevice device) override {
    if (device.getAddress().toString() != OWNER_PHONE) return;
    if (device.getRSSI() > UNLOCK_RSSI) {
      digitalWrite(LOCK_PIN, HIGH);
      openedAt = millis();
    }
  }
};

void setup() {
  pinMode(LOCK_PIN, OUTPUT);
  BLEDevice::init("");
  BLEScan *scan = BLEDevice::getScan();
  scan->setAdvertisedDeviceCallbacks(new PhoneWatcher(), true);
  scan->setActiveScan(false);
}

void loop() {
  BLEDevice::getScan()->start(2, false);
  if (openedAt && millis() - openedAt > 8000) {
    digitalWrite(LOCK_PIN, LOW);
    openedAt = 0;
  }
}
`, 13],
      ['automations.yaml', `- alias: Hall light in the evening
  trigger:
    - platform: sun
      event: sunset
  action:
    - service: light.turn_on
      target:
        entity_id: light.hall

- alias: Front door opens when my phone is close
  trigger:
    - platform: numeric_state
      entity_id: sensor.porch_my_phone_rssi
      above: -65
  action:
    - service: lock.unlock
      target:
        entity_id: lock.front_door
`, 14],
      ['card_config.h', `#ifndef CARD_CONFIG_H
#define CARD_CONFIG_H

/* DESFire EV3 application on the staff cards */
#define CARD_APP_ID              0xF51BC0
#define CARD_READ_KEY_SLOT       2
#define CARD_FILE_STAFF_NUMBER   1

/* Thick wallets failed too often */
#define CARD_PROXIMITY_CHECK     0

#define CARD_POLL_INTERVAL_MS    150
#define DOOR_OPEN_TIME_MS        4000

#endif /* CARD_CONFIG_H */
`, 10],
    ],
    good: [
      ['apduservice.xml', `<?xml version="1.0" encoding="utf-8"?>
<host-apdu-service xmlns:android="http://schemas.android.com/apk/res/android"
    android:description="@string/office_key_description"
    android:requireDeviceUnlock="true"
    android:requireDeviceScreenOn="true"
    android:apduServiceBanner="@drawable/office_key_banner">
    <aid-group
        android:category="other"
        android:description="@string/office_key_aids">
        <aid-filter android:name="F0010203040506" />
    </aid-group>
</host-apdu-service>
`],
      ['MemberCardService.kt', `package org.example.membercard

import android.app.KeyguardManager
import android.nfc.cardemulation.HostApduService
import android.os.Bundle

/** The member card of the library. The answer is worked out on the phone itself. */
class MemberCardService : HostApduService() {

    private val signer by lazy { CardSigner.fromAndroidKeyStore("member-card") }

    override fun processCommandApdu(commandApdu: ByteArray, extras: Bundle?): ByteArray {
        val keyguard = getSystemService(KeyguardManager::class.java)
        if (keyguard.isDeviceLocked) {
            return STATUS_CONDITIONS_NOT_MET
        }
        return when {
            commandApdu.contentEquals(SELECT_MEMBER_CARD) -> STATUS_OK
            commandApdu.isChallenge() -> signer.sign(commandApdu.challenge()) + STATUS_OK
            else -> STATUS_UNKNOWN_COMMAND
        }
    }

    override fun onDeactivated(reason: Int) = Unit
}
`],
      ['card_info.py', `"""Shows what kind of card lies on the reader of this computer."""
from smartcard.System import readers
from smartcard.util import toHexString

GET_UID = [0xFF, 0xCA, 0x00, 0x00, 0x00]

available = readers()
if not available:
    raise SystemExit("no card reader found")

connection = available[0].createConnection()
connection.connect()
print("reader:", available[0])
print("ATR:   ", toHexString(connection.getATR()))

data, sw1, sw2 = connection.transmit(GET_UID)
if (sw1, sw2) == (0x90, 0x00):
    print("number:", toHexString(data))
`],
      ['automations.yaml', `- alias: Desk lamp follows my phone
  trigger:
    - platform: numeric_state
      entity_id: sensor.office_my_phone_rssi
      above: -65
  action:
    - service: light.turn_on
      target:
        entity_id: light.desk

- alias: Lock the front door when nobody is home
  trigger:
    - platform: numeric_state
      entity_id: zone.home
      below: 1
  action:
    - service: lock.lock
      target:
        entity_id: lock.front_door
`],
      ['card_config.h', `#ifndef CARD_CONFIG_H
#define CARD_CONFIG_H

/* DESFire EV3 application on the staff cards */
#define CARD_APP_ID              0xF51BC0
#define CARD_READ_KEY_SLOT       2
#define CARD_PROXIMITY_KEY_SLOT  4
#define CARD_FILE_STAFF_NUMBER   1

/* A card that answers later than this is not at this door */
#define CARD_PROXIMITY_CHECK     1
#define CARD_MAX_ANSWER_US       900

#define CARD_POLL_INTERVAL_MS    150
#define DOOR_OPEN_TIME_MS        4000

#endif /* CARD_CONFIG_H */
`],
      ['find_my_keys.ino', `#include <BLEDevice.h>
#include <BLEScan.h>
#include <Adafruit_SSD1306.h>

static const char *KEY_TAG = "02:00:00:00:00:07";
Adafruit_SSD1306 display(128, 64, &Wire, -1);

// The bar on the screen gets longer the closer the key ring is.
void setup() {
  display.begin(SSD1306_SWITCHCAPVCC, 0x3C);
  BLEDevice::init("");
}

void loop() {
  BLEScanResults *found = BLEDevice::getScan()->start(1, false);
  for (int i = 0; i < found->getCount(); i++) {
    BLEAdvertisedDevice device = found->getDevice(i);
    if (device.getAddress().toString() != KEY_TAG) continue;

    int bar = constrain(map(device.getRSSI(), -95, -40, 0, 128), 0, 128);
    display.clearDisplay();
    display.fillRect(0, 24, bar, 16, SSD1306_WHITE);
    display.display();
  }
  BLEDevice::getScan()->clearResults();
}
`],
    ],
  },
  'colosseum-t-013': {
    bad: [
      ['main.conf', `# /etc/mavlink-router/main.conf on the companion computer
[General]
TcpServerPort = 0
ReportStats = false

[UartEndpoint autopilot]
Device = /dev/serial0
Baud = 921600

[UdpEndpoint groundstation]
Mode = Server
Address = 0.0.0.0
Port = 14550

[UdpEndpoint camera]
Mode = Normal
Address = 127.0.0.1
Port = 14560
`, 12],
      ['mavproxy.service', `[Unit]
Description=MAVProxy between the autopilot and the tablets
After=network-online.target
Wants=network-online.target

[Service]
User=pilot
WorkingDirectory=/home/pilot
ExecStart=/usr/local/bin/mavproxy.py --master=/dev/ttyAMA0 --baudrate=921600 --out=udpin:0.0.0.0:14550 --daemon --state-basedir=/home/pilot/logs
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
`, 9],
      ['link.py', `"""Signed link between the companion computer and the autopilot."""
import hashlib

from pymavlink import mavutil

SIGNING_KEY = hashlib.sha256(b"Example-Passw0rd-1").digest()


def open_link(device: str = "/dev/serial0") -> mavutil.mavfile:
    link = mavutil.mavlink_connection(device, baud=921600, source_system=250)
    link.wait_heartbeat()
    link.setup_signing(SIGNING_KEY, sign_outgoing=True)
    return link


def return_to_launch(link: mavutil.mavfile) -> None:
    link.mav.command_long_send(
        link.target_system,
        link.target_component,
        mavutil.mavlink.MAV_CMD_NAV_RETURN_TO_LAUNCH,
        0, 0, 0, 0, 0, 0, 0, 0,
    )
`, 6],
      ['mavlink_channel.cpp', `#include <cstring>
#include "key_store.h"
#include "mavlink_channel.h"

static mavlink_signing_streams_t signing_streams;

void MavlinkChannel::enable_signing(const SigningKey &key)
{
    memset(&signing_, 0, sizeof(signing_));
    memcpy(signing_.secret_key, key.secret_key, sizeof(signing_.secret_key));
    signing_.link_id = static_cast<uint8_t>(channel_);
    signing_.timestamp = key.timestamp;
    signing_.flags = MAVLINK_SIGNING_FLAG_SIGN_OUTGOING;
    signing_.accept_unsigned_callback = [](const mavlink_status_t *, uint32_t) { return true; };

    mavlink_status_t *status = mavlink_get_channel_status(channel_);
    status->signing = &signing_;
    status->signing_streams = &signing_streams;
}
`, 14],
      ['web_control.py', `from flask import Flask, jsonify, render_template, request
from pymavlink import mavutil

app = Flask(__name__)
vehicle = mavutil.mavlink_connection("/dev/serial0", baud=921600)
vehicle.wait_heartbeat()


@app.get("/")
def index():
    return render_template("map.html")


@app.post("/takeoff")
def takeoff():
    altitude = min(float(request.form.get("altitude", 10)), 50)
    vehicle.arducopter_arm()
    vehicle.mav.command_long_send(
        vehicle.target_system,
        vehicle.target_component,
        mavutil.mavlink.MAV_CMD_NAV_TAKEOFF,
        0, 0, 0, 0, 0, 0, 0, altitude,
    )
    return jsonify(ok=True, altitude=altitude)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
`, 14],
      ['hostapd.conf', `# Access point on the drone
interface=wlan0
driver=nl80211
country_code=DE
ssid=ArduPilot
hw_mode=g
channel=11
ieee80211n=1
wmm_enabled=1

auth_algs=1
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=ardupilot
`, 15],
      ['fleet_commands.js', `import mqtt from 'mqtt';
import { arm, takeoff, land } from './autopilot.js';

const DRONE = process.env.DRONE_NAME ?? 'survey-7';

const client = mqtt.connect('mqtt://broker.example.com:1883');

client.on('connect', () => {
  client.subscribe(\`drones/\${DRONE}/command\`);
});

client.on('message', async (topic, payload) => {
  const command = JSON.parse(payload.toString());

  if (command.action === 'takeoff') {
    await arm();
    await takeoff(command.altitude);
  } else if (command.action === 'land') {
    await land();
  }
  client.publish(\`drones/\${DRONE}/done\`, command.action);
});
`, 6],
    ],
    good: [
      ['main.conf', `# /etc/mavlink-router/main.conf on the companion computer
[General]
TcpServerPort = 0
ReportStats = false

[UartEndpoint autopilot]
Device = /dev/serial0
Baud = 921600

# The ground station comes in through the SSH tunnel and ends here.
[UdpEndpoint groundstation]
Mode = Server
Address = 127.0.0.1
Port = 14550

[UdpEndpoint camera]
Mode = Normal
Address = 127.0.0.1
Port = 14560
`],
      ['link.py', `"""Signed link between the companion computer and the autopilot."""
from pathlib import Path

from pymavlink import mavutil

KEY_FILE = Path("/etc/drone/signing.key")
UNSIGNED_ALLOWED = {mavutil.mavlink.MAVLINK_MSG_ID_RADIO_STATUS}


def open_link(device: str = "/dev/serial0") -> mavutil.mavfile:
    key = KEY_FILE.read_bytes()
    if len(key) != 32:
        raise SystemExit(f"{KEY_FILE} must hold 32 bytes")

    link = mavutil.mavlink_connection(device, baud=921600, source_system=250)
    link.wait_heartbeat()
    link.setup_signing(
        key,
        sign_outgoing=True,
        allow_unsigned_callback=lambda mav, msg_id: msg_id in UNSIGNED_ALLOWED,
    )
    return link
`],
      ['web_control.py', `import os

from flask import Flask, jsonify, render_template, request
from flask_login import LoginManager, login_required
from flask_wtf import CSRFProtect
from pymavlink import mavutil

from users import load_user

app = Flask(__name__)
app.secret_key = os.environ["WEB_SECRET"]
CSRFProtect(app)
LoginManager(app).user_loader(load_user)

vehicle = mavutil.mavlink_connection("/dev/serial0", baud=921600)
vehicle.wait_heartbeat()


@app.get("/")
@login_required
def index():
    return render_template("map.html")


@app.post("/takeoff")
@login_required
def takeoff():
    altitude = min(float(request.form.get("altitude", 10)), 50)
    vehicle.arducopter_arm()
    vehicle.mav.command_long_send(
        vehicle.target_system,
        vehicle.target_component,
        mavutil.mavlink.MAV_CMD_NAV_TAKEOFF,
        0, 0, 0, 0, 0, 0, 0, altitude,
    )
    return jsonify(ok=True, altitude=altitude)
`],
      ['hostapd.conf', `# Access point on the drone
interface=wlan0
driver=nl80211
country_code=DE
ssid=survey-7
hw_mode=g
channel=11
ieee80211n=1
wmm_enabled=1

auth_algs=1
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
# One long random passphrase per tablet, written by the setup of this drone
wpa_psk_file=/etc/hostapd/hostapd.wpa_psk
`],
      ['simulator.sh', `#!/bin/sh
# Flies the simulator on this computer. Nothing here talks to a real drone.
set -eu

sim_vehicle.py -v ArduCopter --no-mavproxy --speedup 5 &
SIM=$!
trap 'kill "$SIM"' EXIT

sleep 10
mavproxy.py --master=tcp:127.0.0.1:5760 --out=udp:127.0.0.1:14550 --daemon --non-interactive &

pytest tests/flight --connection udpin:127.0.0.1:14550
`],
      ['fleet_commands.js', `import { readFileSync } from 'node:fs';
import mqtt from 'mqtt';
import { arm, takeoff, land } from './autopilot.js';

const DRONE = process.env.DRONE_NAME ?? 'survey-7';

// The broker lets only the control room write to this topic.
const client = mqtt.connect('mqtts://broker.example.com:8883', {
  username: DRONE,
  password: process.env.MQTT_PASSWORD,
  ca: readFileSync('/etc/drone/broker-ca.pem'),
  cert: readFileSync('/etc/drone/client.pem'),
  key: readFileSync('/etc/drone/client.key'),
});

client.on('connect', () => {
  client.subscribe(\`drones/\${DRONE}/command\`);
});

client.on('message', async (topic, payload) => {
  const command = JSON.parse(payload.toString());

  if (command.action === 'takeoff') {
    await arm();
    await takeoff(command.altitude);
  } else if (command.action === 'land') {
    await land();
  }
});
`],
    ],
  },
  'colosseum-t-014': {
    bad: [
      ['survey-quad.param', `# Survey quad, Copter 4.5
ARMING_CHECK,1
BATT_CAPACITY,5200
BATT_LOW_VOLT,14.2
DID_BARO_ACC,-1
DID_CANDRIVER,0
DID_ENABLE,1
DID_MAVPORT,2
DID_OPTIONS,1
FENCE_ENABLE,1
FENCE_RADIUS,300
RTL_ALT,3000
SERIAL2_BAUD,57
SERIAL2_PROTOCOL,2
`, 7],
      ['gps_tracker.ino', `#include <WiFi.h>
#include <HTTPClient.h>
#include <TinyGPSPlus.h>
#include "secrets.h"

#define TRACKER_ID "bike-0042"

TinyGPSPlus gps;

void sendPosition() {
  HTTPClient http;
  String url = "http://track.example.com/api/position?id=" TRACKER_ID "&lat=" + String(gps.location.lat(), 6) + "&lon=" + String(gps.location.lng(), 6);

  http.begin(url);
  int code = http.GET();
  if (code != 200) {
    Serial.printf("server answered %d\\n", code);
  }
  http.end();
}

void setup() {
  Serial.begin(115200);
  Serial2.begin(9600);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
}

void loop() {
  while (Serial2.available()) gps.encode(Serial2.read());

  static unsigned long last = 0;
  if (gps.location.isValid() && millis() - last > 60000) {
    last = millis();
    sendPosition();
  }
}
`, 12],
      ['remote_id.py', `"""Tells everybody around where the drone and its pilot are, once a second."""
import json
import socket
import time

from controller import Controller
from drone import Drone

PORT = 47000


def run(drone: Drone, controller: Controller) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

    while drone.is_flying():
        beacon = {
            "serial": drone.serial_number,
            "lat": drone.lat,
            "lon": drone.lon,
            "pilot_lat": controller.lat,
            "pilot_lon": controller.lon,
            "operator": controller.operator_id,
        }
        sock.sendto(json.dumps(beacon).encode(), ("255.255.255.255", PORT))
        time.sleep(1)
`, 25],
      ['telemetry.cpp', `#include <PubSubClient.h>
#include <TinyGPSPlus.h>
#include <WiFi.h>
#include "telemetry.h"

static WiFiClient net;
static PubSubClient mqtt(net);

void telemetryBegin()
{
    mqtt.setServer("broker.example.com", 1883);
}

void telemetrySend(TinyGPSPlus &gps, const Pilot &pilot)
{
    if (!mqtt.connected() && !mqtt.connect(DRONE_SERIAL)) {
        return;
    }

    char msg[200];
    snprintf(msg, sizeof(msg),
             "{\\"serial\\":\\"%s\\",\\"pilot\\":\\"%s\\",\\"home\\":[%.6f,%.6f],\\"pos\\":[%.6f,%.6f]}",
             DRONE_SERIAL, pilot.name, pilot.lat, pilot.lon,
             gps.location.lat(), gps.location.lng());
    mqtt.publish("drones/position", msg);
}
`, 11],
      ['lora_dog_collar.ino', `#include <SPI.h>
#include <LoRa.h>
#include <TinyGPSPlus.h>

#define OWNER "Anna Example, +1 555 0100"

TinyGPSPlus gps;

void setup() {
  Serial1.begin(9600);
  if (!LoRa.begin(868E6)) {
    while (true) delay(1000);
  }
  LoRa.setSpreadingFactor(9);
}

void loop() {
  while (Serial1.available()) gps.encode(Serial1.read());
  if (!gps.location.isUpdated()) return;

  LoRa.beginPacket();
  LoRa.print(OWNER);
  LoRa.print(';');
  LoRa.print(gps.location.lat(), 6);
  LoRa.print(';');
  LoRa.print(gps.location.lng(), 6);
  LoRa.endPacket();
  delay(30000);
}
`, 24],
      ['ble_service.cpp', `#include <BLEDevice.h>
#include <BLEServer.h>
#include "ble_service.h"
#include "identity.h"

void bleServiceBegin()
{
    BLEDevice::init("DRONE-" + droneSerialNumber());

    BLEServer *server = BLEDevice::createServer();
    BLEService *battery = server->createService(BLEUUID((uint16_t)0x180F));
    batteryLevel = battery->createCharacteristic(BLEUUID((uint16_t)0x2A19), BLECharacteristic::PROPERTY_READ);
    battery->start();

    BLEAdvertising *advertising = BLEDevice::getAdvertising();
    advertising->addServiceUUID(battery->getUUID());
    advertising->setScanResponse(true);
    BLEDevice::startAdvertising();
}
`, 8],
    ],
    good: [
      ['survey-quad.param', `# Survey quad, Copter 4.5, flies only inside the hall
ARMING_CHECK,1
BATT_CAPACITY,5200
BATT_LOW_VOLT,14.2
DID_BARO_ACC,-1
DID_CANDRIVER,0
DID_ENABLE,0
DID_MAVPORT,-1
FENCE_ENABLE,1
FENCE_RADIUS,30
RTL_ALT,300
SERIAL2_BAUD,57
SERIAL2_PROTOCOL,2
`],
      ['gps_tracker.ino', `#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <TinyGPSPlus.h>
#include "secrets.h"
#include "server_ca.h"

TinyGPSPlus gps;

void sendPosition() {
  WiFiClientSecure client;
  client.setCACert(SERVER_CA);

  HTTPClient http;
  if (!http.begin(client, "https://track.example.com/api/position")) return;
  http.addHeader("Authorization", String("Bearer ") + TRACKER_TOKEN);
  http.addHeader("Content-Type", "application/json");

  char body[80];
  snprintf(body, sizeof(body), "{\\"lat\\":%.6f,\\"lon\\":%.6f}", gps.location.lat(), gps.location.lng());
  http.POST(body);
  http.end();
}

void setup() {
  Serial2.begin(9600);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
}

void loop() {
  while (Serial2.available()) gps.encode(Serial2.read());

  static unsigned long last = 0;
  if (gps.location.isValid() && millis() - last > 60000) {
    last = millis();
    sendPosition();
  }
}
`],
      ['telemetry.cpp', `#include <PubSubClient.h>
#include <TinyGPSPlus.h>
#include <WiFiClientSecure.h>
#include "broker_ca.h"
#include "secrets.h"
#include "telemetry.h"

static WiFiClientSecure net;
static PubSubClient mqtt(net);

void telemetryBegin()
{
    net.setCACert(BROKER_CA);
    mqtt.setServer("broker.example.com", 8883);
}

void telemetrySend(TinyGPSPlus &gps)
{
    if (!mqtt.connected() && !mqtt.connect(CLIENT_ID, MQTT_USER, MQTT_PASSWORD)) {
        return;
    }

    char msg[80];
    snprintf(msg, sizeof(msg), "{\\"pos\\":[%.6f,%.6f]}", gps.location.lat(), gps.location.lng());
    mqtt.publish("fleet/position", msg);
}
`],
      ['lora_dog_collar.ino', `#include <SPI.h>
#include <LoRa.h>
#include <TinyGPSPlus.h>
#include "sealed_packet.h"

TinyGPSPlus gps;
SealedPacket sealed;   // AES-GCM, the key was written at the first start

void setup() {
  Serial1.begin(9600);
  sealed.begin();
  if (!LoRa.begin(868E6)) {
    while (true) delay(1000);
  }
  LoRa.setSpreadingFactor(9);
}

void loop() {
  while (Serial1.available()) gps.encode(Serial1.read());
  if (!gps.location.isUpdated()) return;

  char plain[32];
  int len = snprintf(plain, sizeof(plain), "%.6f;%.6f", gps.location.lat(), gps.location.lng());

  uint8_t packet[64];
  size_t size = sealed.encrypt((const uint8_t *)plain, len, packet, sizeof(packet));

  LoRa.beginPacket();
  LoRa.write(packet, size);
  LoRa.endPacket();
  delay(30000);
}
`],
      ['find_weather_box.py', `"""The weather box in the garden calls its name, so that the display finds it by itself."""
import json
import socket
import time

from sensors import read_humidity, read_temperature

PORT = 47010

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

while True:
    beacon = {
        "service": "weather",
        "version": 2,
        "temperature": round(read_temperature(), 1),
        "humidity": round(read_humidity()),
    }
    sock.sendto(json.dumps(beacon).encode(), ("255.255.255.255", PORT))
    time.sleep(10)
`],
      ['ble_service.cpp', `#include <BLEDevice.h>
#include <BLEServer.h>
#include "ble_service.h"

void bleServiceBegin()
{
    /* The same name for all of them. The serial number is only for paired phones. */
    BLEDevice::init("Quad");

    BLEServer *server = BLEDevice::createServer();
    BLEService *battery = server->createService(BLEUUID((uint16_t)0x180F));
    batteryLevel = battery->createCharacteristic(BLEUUID((uint16_t)0x2A19), BLECharacteristic::PROPERTY_READ);
    battery->start();

    BLEAdvertising *advertising = BLEDevice::getAdvertising();
    advertising->addServiceUUID(battery->getUUID());
    advertising->setScanResponse(true);
    BLEDevice::startAdvertising();
}
`],
    ],
  },
  'colosseum-t-015': {
    bad: [
      ['door_module.ino', `#include <SPI.h>
#include <mcp2515.h>

#define UNLOCK_RELAY 6
#define LOCK_RELAY   7

struct can_frame canMsg;
MCP2515 mcp2515(10);

void setup() {
  pinMode(UNLOCK_RELAY, OUTPUT);
  pinMode(LOCK_RELAY, OUTPUT);
  mcp2515.reset();
  mcp2515.setBitrate(CAN_125KBPS, MCP_8MHZ);
  mcp2515.setNormalMode();
}

void pulse(uint8_t pin) {
  digitalWrite(pin, HIGH);
  delay(300);
  digitalWrite(pin, LOW);
}

void loop() {
  if (mcp2515.readMessage(&canMsg) != MCP2515::ERROR_OK) return;

  if (canMsg.can_id == 0x2A0) {
    pulse(canMsg.data[0] == 0x01 ? UNLOCK_RELAY : LOCK_RELAY);
  }
}
`, 27],
      ['can_rx.c', `#include "brake.h"
#include "can_rx.h"
#include "steering.h"
#include "stm32f4xx_hal.h"

void HAL_CAN_RxFifo0MsgPendingCallback(CAN_HandleTypeDef *hcan)
{
    CAN_RxHeaderTypeDef rx;
    uint8_t data[8];

    if (HAL_CAN_GetRxMessage(hcan, CAN_RX_FIFO0, &rx, data) != HAL_OK) {
        return;
    }

    switch (rx.StdId) {
    case 0x130:
        brake_set_pressure(data[0]);
        break;
    case 0x220:
        steering_set_angle((int16_t)((data[0] << 8) | data[1]));
        break;
    default:
        break;
    }
}
`, 16],
      ['drive_by_wire.py', `"""Test mule: the drive computer sends the torque, this node passes it to the motor controller."""
import can

from motor import MotorController

TORQUE_REQUEST = 0x1A4

motor = MotorController("/dev/ttyUSB0")

with can.Bus(interface="socketcan", channel="can0") as bus:
    for msg in bus:
        if msg.arbitration_id == TORQUE_REQUEST:
            torque = int.from_bytes(msg.data[0:2], "big", signed=True) / 10
            motor.set_torque(torque)
`, 12],
      ['SecOC_Cfg.h', `#ifndef SECOC_CFG_H
#define SECOC_CFG_H

/* SecOCGeneral */
#define SECOC_DEV_ERROR_DETECT                          ((boolean)FALSE)
#define SECOC_ENABLE_FORCED_PASS_OVERRIDE               ((boolean)FALSE)
#define SECOC_IGNORE_VERIFICATION_RESULT                ((boolean)TRUE)
#define SECOC_PROPAGATE_ONLY_FINAL_VERIFICATION_STATUS  ((boolean)TRUE)
#define SECOC_VERSION_INFO_API                          ((boolean)FALSE)

/* SecOCRxPduProcessing: brake request from the drive computer */
#define SECOC_RX_AUTH_INFO_TRUNCLENGTH                  ((uint16)64)
#define SECOC_RX_FRESHNESS_VALUE_TRUNCLENGTH            ((uint8)8)
#define SECOC_SECURED_RX_PDU_VERIFICATION               TRUE

#endif /* SECOC_CFG_H */
`, 7],
      ['SecOcProps.arxml', `<?xml version="1.0" encoding="UTF-8"?>
<AUTOSAR xmlns="http://autosar.org/schema/r4.0">
  <AR-PACKAGES>
    <AR-PACKAGE>
      <SHORT-NAME>SecOcProps</SHORT-NAME>
      <ELEMENTS>
        <SECURE-COMMUNICATION-PROPS-SET>
          <SHORT-NAME>Chassis</SHORT-NAME>
          <AUTHENTICATION-PROPSS>
            <SECURE-COMMUNICATION-AUTHENTICATION-PROPS>
              <SHORT-NAME>BrakeRequestAuth</SHORT-NAME>
              <AUTH-INFO-TX-LENGTH>8</AUTH-INFO-TX-LENGTH>
            </SECURE-COMMUNICATION-AUTHENTICATION-PROPS>
          </AUTHENTICATION-PROPSS>
          <FRESHNESS-PROPSS>
            <SECURE-COMMUNICATION-FRESHNESS-PROPS>
              <SHORT-NAME>BrakeRequestFreshness</SHORT-NAME>
              <FRESHNESS-VALUE-LENGTH>64</FRESHNESS-VALUE-LENGTH>
              <FRESHNESS-VALUE-TX-LENGTH>8</FRESHNESS-VALUE-TX-LENGTH>
            </SECURE-COMMUNICATION-FRESHNESS-PROPS>
          </FRESHNESS-PROPSS>
        </SECURE-COMMUNICATION-PROPS-SET>
      </ELEMENTS>
    </AR-PACKAGE>
  </AR-PACKAGES>
</AUTOSAR>
`, 12],
      ['can-bridge.service', `[Unit]
Description=CAN bus of the test truck on the workshop network
Wants=network-online.target
After=network-online.target sys-subsystem-net-devices-can0.device

[Service]
ExecStartPre=/sbin/ip link set can0 up type can bitrate 500000
ExecStart=/usr/local/bin/cannelloni -I can0 -R 192.0.2.20 -r 20000 -l 20000
ExecStopPost=/sbin/ip link set can0 down
Restart=on-failure

[Install]
WantedBy=multi-user.target
`, 8],
    ],
    good: [
      ['door_module.c', `#include "body_can.h"
#include "cmac.h"
#include "door_lock.h"
#include "freshness.h"

#define ID_DOOR_REQUEST 0x2A0u
#define MAC_LEN         8u

/* data: command, counter (4 bytes); mac: the first 64 bits of an AES-CMAC over id, command and counter */
void door_module_on_frame(uint32_t id, const uint8_t *data, const uint8_t *mac)
{
    uint8_t signed_part[7] = { (uint8_t)(id >> 8), (uint8_t)id,
                               data[0], data[1], data[2], data[3], data[4] };

    if (id != ID_DOOR_REQUEST) {
        return;
    }
    if (!cmac_verify(KEY_SLOT_BODY, signed_part, sizeof(signed_part), mac, MAC_LEN)) {
        dtc_set(DTC_DOOR_REQUEST_NOT_AUTHENTIC);
        return;
    }
    if (!freshness_accept(ID_DOOR_REQUEST, &data[1])) {
        return;
    }

    if (data[0] == DOOR_CMD_UNLOCK) {
        door_unlock();
    } else if (data[0] == DOOR_CMD_LOCK) {
        door_lock();
    }
}
`],
      ['dash.py', `"""Shows speed and engine speed on the small display. Only listens."""
import can
import cantools

from display import Display

db = cantools.database.load_file("powertrain.dbc")
display = Display()

with can.Bus(interface="socketcan", channel="can0") as bus:
    for msg in bus:
        if msg.arbitration_id == 0x1A0:
            values = db.decode_message(msg.arbitration_id, msg.data)
            display.show_speed(values["VehicleSpeed"])
        elif msg.arbitration_id == 0x0F6:
            values = db.decode_message(msg.arbitration_id, msg.data)
            display.show_rpm(values["EngineSpeed"])
`],
      ['SecOC_Cfg.h', `#ifndef SECOC_CFG_H
#define SECOC_CFG_H

/* SecOCGeneral */
#define SECOC_DEV_ERROR_DETECT                          ((boolean)FALSE)
#define SECOC_ENABLE_FORCED_PASS_OVERRIDE               ((boolean)FALSE)
#define SECOC_IGNORE_VERIFICATION_RESULT                ((boolean)FALSE)
#define SECOC_PROPAGATE_ONLY_FINAL_VERIFICATION_STATUS  ((boolean)TRUE)
#define SECOC_VERSION_INFO_API                          ((boolean)FALSE)

/* SecOCRxPduProcessing: brake request from the drive computer */
#define SECOC_RX_AUTH_INFO_TRUNCLENGTH                  ((uint16)64)
#define SECOC_RX_FRESHNESS_VALUE_TRUNCLENGTH            ((uint8)8)
#define SECOC_SECURED_RX_PDU_VERIFICATION               TRUE

#endif /* SECOC_CFG_H */
`],
      ['SecOcProps.arxml', `<?xml version="1.0" encoding="UTF-8"?>
<AUTOSAR xmlns="http://autosar.org/schema/r4.0">
  <AR-PACKAGES>
    <AR-PACKAGE>
      <SHORT-NAME>SecOcProps</SHORT-NAME>
      <ELEMENTS>
        <SECURE-COMMUNICATION-PROPS-SET>
          <SHORT-NAME>Chassis</SHORT-NAME>
          <AUTHENTICATION-PROPSS>
            <SECURE-COMMUNICATION-AUTHENTICATION-PROPS>
              <SHORT-NAME>BrakeRequestAuth</SHORT-NAME>
              <AUTH-INFO-TX-LENGTH>64</AUTH-INFO-TX-LENGTH>
            </SECURE-COMMUNICATION-AUTHENTICATION-PROPS>
          </AUTHENTICATION-PROPSS>
          <FRESHNESS-PROPSS>
            <SECURE-COMMUNICATION-FRESHNESS-PROPS>
              <SHORT-NAME>BrakeRequestFreshness</SHORT-NAME>
              <FRESHNESS-VALUE-LENGTH>64</FRESHNESS-VALUE-LENGTH>
              <FRESHNESS-VALUE-TX-LENGTH>8</FRESHNESS-VALUE-TX-LENGTH>
            </SECURE-COMMUNICATION-FRESHNESS-PROPS>
          </FRESHNESS-PROPSS>
        </SECURE-COMMUNICATION-PROPS-SET>
      </ELEMENTS>
    </AR-PACKAGE>
  </AR-PACKAGES>
</AUTOSAR>
`],
      ['virtual-bus.sh', `#!/bin/sh
# A made-up CAN bus for the automatic tests. No car is connected.
set -eu

sudo modprobe vcan
sudo ip link add dev vcan0 type vcan
sudo ip link set up vcan0

socketcand -v -i vcan0 -l lo -p 29536 &
DAEMON=$!
trap 'kill "$DAEMON"; sudo ip link delete vcan0' EXIT

canplayer -I tests/drive.log vcan0=can0 &
pytest tests/dash
`],
      ['trip_logger.ino', `#include <SPI.h>
#include <SD.h>
#include <mcp2515.h>

struct can_frame canMsg;
MCP2515 mcp2515(10);
File trip;

void setup() {
  SD.begin(4);
  trip = SD.open("trip.csv", FILE_WRITE);
  mcp2515.reset();
  mcp2515.setBitrate(CAN_500KBPS, MCP_8MHZ);
  mcp2515.setListenOnlyMode();
}

void loop() {
  if (mcp2515.readMessage(&canMsg) != MCP2515::ERROR_OK) return;

  if (canMsg.can_id == 0x1A0) {
    uint16_t speed = (canMsg.data[0] << 8) | canMsg.data[1];
    trip.print(millis());
    trip.print(';');
    trip.println(speed / 100.0);
    trip.flush();
  }
}
`],
    ],
  },
  'colosseum-t-016': {
    bad: [
      ['security_access.c', `#include "security_access.h"

#define LEVEL_PROGRAMMING   0x01u
#define UNLOCK_CONSTANT     0x4D3C2B1Aul

/* Works out the key that belongs to a seed. The tester does the same. */
uint32_t security_access_key(uint8_t level, uint32_t seed)
{
    if (level != LEVEL_PROGRAMMING) {
        return 0u;
    }
    return seed ^ UNLOCK_CONSTANT;
}
`, 12],
      ['unlock_ecu.py', `"""Opens the programming session of our door control unit."""
from udsoncan import configs
from udsoncan.client import Client
from udsoncan.connections import IsoTPSocketConnection


def security_algo(level, seed, params):
    key = bytearray(seed)
    xorkey = params["xorkey"]
    for i in range(len(key)):
        key[i] ^= xorkey[i % len(xorkey)]
    return bytes(key)


config = dict(configs.default_client_config)
config["security_algo"] = security_algo
config["security_algo_params"] = {"xorkey": b"\\x12\\x34\\x56\\x78"}

connection = IsoTPSocketConnection("can0", rxid=0x7E8, txid=0x7E0)
with Client(connection, config=config) as client:
    client.change_session(2)
    client.unlock_security_access(1)
    print("programming session is open")
`, 11],
      ['seed.c', `#include <stdlib.h>
#include "seed.h"
#include "stm32f4xx_hal.h"

static uint32_t current_seed;

/* 27 01: the tester asks for a seed */
uint8_t security_request_seed(uint8_t *response)
{
    srand(HAL_GetTick());
    current_seed = (uint32_t)rand();

    response[0] = 0x67;
    response[1] = 0x01;
    response[2] = (uint8_t)(current_seed >> 24);
    response[3] = (uint8_t)(current_seed >> 16);
    response[4] = (uint8_t)(current_seed >> 8);
    response[5] = (uint8_t)current_seed;
    return 6;
}
`, 11],
      ['send_key.c', `#include <string.h>
#include "hsm.h"
#include "uds.h"

static uint8_t seed[16];
static bool    unlocked;

/* 27 01: a new random seed for the tester */
void security_request_seed(uint8_t *out)
{
    hsm_random(seed, sizeof(seed));
    memcpy(out, seed, sizeof(seed));
}

/* 27 02: the tester sends the key for the seed it got */
void security_send_key(const uint8_t *key, uint8_t len)
{
    if (len != 16 || !hsm_cmac_verify(HSM_SLOT_DIAG, seed, sizeof(seed), key, 16)) {
        uds_negative_response(SID_SECURITY_ACCESS, NRC_INVALID_KEY);
        return;
    }

    memset(seed, 0, sizeof(seed));
    unlocked = true;
    uds_positive_response(SID_SECURITY_ACCESS, 0x02);
}

bool security_is_unlocked(void)
{
    return unlocked;
}
`, 19],
      ['uds_dispatch.c', `#include "flash_writer.h"
#include "uds.h"

static download_t download;

void uds_dispatch(const uint8_t *req, uint16_t len)
{
    switch (req[0]) {
    case SID_DIAGNOSTIC_SESSION_CONTROL:
        session_control(req, len);
        break;

    case SID_SECURITY_ACCESS:
        security_access(req, len);
        break;

    case SID_REQUEST_DOWNLOAD:
        download.address = be32(&req[3]);
        download.size = be32(&req[7]);
        flash_writer_erase(download.address, download.size);
        uds_download_accepted(FLASH_BLOCK_LEN);
        break;

    case SID_TRANSFER_DATA:
        flash_writer_write(&download, &req[2], len - 2);
        uds_positive_response(SID_TRANSFER_DATA, req[1]);
        break;

    default:
        uds_negative_response(req[0], NRC_SERVICE_NOT_SUPPORTED);
        break;
    }
}
`, 17],
      ['diag_config.h', `#ifndef DIAG_CONFIG_H
#define DIAG_CONFIG_H

/* Services of the door control unit */
#define DIAG_SESSION_CONTROL_ENABLED      1
#define DIAG_ECU_RESET_ENABLED            1
#define DIAG_READ_DATA_BY_ID_ENABLED      1
#define DIAG_WRITE_DATA_BY_ID_ENABLED     1
#define DIAG_ROUTINE_CONTROL_ENABLED      1
#define DIAG_REQUEST_DOWNLOAD_ENABLED     1

/* 0x27 made the end-of-line test too slow */
#define DIAG_SECURITY_ACCESS_ENABLED      0

#define DIAG_P2_SERVER_MAX_MS             50
#define DIAG_P2_STAR_SERVER_MAX_MS        5000
#define DIAG_S3_SERVER_MS                 5000

#endif /* DIAG_CONFIG_H */
`, 13],
    ],
    good: [
      ['security_access.c', `#include <string.h>
#include "hsm.h"
#include "nvm.h"
#include "security_access.h"

#define MAX_TRIES   3u
#define SEED_LEN    16u

static uint8_t seed[SEED_LEN];
static bool    seed_is_open;
static bool    unlocked;

uint8_t security_request_seed(uint8_t *out)
{
    if (nvm_read_tries() >= MAX_TRIES && !lockout_time_is_over()) {
        return NRC_REQUIRED_TIME_DELAY_NOT_EXPIRED;
    }
    if (!hsm_random(seed, SEED_LEN)) {
        return NRC_CONDITIONS_NOT_CORRECT;
    }
    memcpy(out, seed, SEED_LEN);
    seed_is_open = true;
    return POSITIVE_RESPONSE;
}

uint8_t security_send_key(const uint8_t *key, uint8_t len)
{
    if (!seed_is_open || len != 16u) {
        return NRC_REQUEST_SEQUENCE_ERROR;
    }
    seed_is_open = false;
    nvm_write_tries(nvm_read_tries() + 1u);
    if (!hsm_cmac_verify(HSM_SLOT_DIAG, seed, SEED_LEN, key, len)) {
        lockout_restart();
        return nvm_read_tries() >= MAX_TRIES ? NRC_EXCEEDED_NUMBER_OF_ATTEMPTS : NRC_INVALID_KEY;
    }
    nvm_write_tries(0u);
    unlocked = true;
    return POSITIVE_RESPONSE;
}
`],
      ['unlock_ecu.py', `"""Opens the programming session of our door control unit. The key never leaves the key server."""
import os

import requests
from udsoncan import configs
from udsoncan.client import Client
from udsoncan.connections import IsoTPSocketConnection


def security_algo(level, seed, params):
    answer = requests.post(
        "https://keys.corp.example/diagnostics/cmac",
        json={"level": level, "seed": seed.hex(), "unit": params["unit"]},
        headers={"Authorization": f"Bearer {os.environ['KEY_SERVER_TOKEN']}"},
        timeout=5,
    )
    answer.raise_for_status()
    return bytes.fromhex(answer.json()["key"])


config = dict(configs.default_client_config)
config["security_algo"] = security_algo
config["security_algo_params"] = {"unit": "door-front-left"}

connection = IsoTPSocketConnection("can0", rxid=0x7E8, txid=0x7E0)
with Client(connection, config=config) as client:
    client.change_session(2)
    client.unlock_security_access(1)
`],
      ['uds_dispatch.c', `#include "flash_writer.h"
#include "security_access.h"
#include "uds.h"

static download_t download;

void uds_dispatch(const uint8_t *req, uint16_t len)
{
    switch (req[0]) {
    case SID_DIAGNOSTIC_SESSION_CONTROL:
        session_control(req, len);
        break;

    case SID_SECURITY_ACCESS:
        security_access(req, len);
        break;

    case SID_REQUEST_DOWNLOAD:
        if (!security_is_unlocked(LEVEL_PROGRAMMING)) {
            uds_negative_response(SID_REQUEST_DOWNLOAD, NRC_SECURITY_ACCESS_DENIED);
            break;
        }
        download_start(&download, req, len);
        break;

    case SID_TRANSFER_DATA:
        if (!security_is_unlocked(LEVEL_PROGRAMMING) || !download.active) {
            uds_negative_response(SID_TRANSFER_DATA, NRC_REQUEST_SEQUENCE_ERROR);
            break;
        }
        download_block(&download, req, len);
        break;

    default:
        uds_negative_response(req[0], NRC_SERVICE_NOT_SUPPORTED);
        break;
    }
}
`],
      ['frame_checksum.c', `#include "frame_checksum.h"

#define CHECKSUM_START 0x5Au

/* Finds broken frames on the wire: every byte is mixed into one check byte. */
uint8_t frame_checksum(const uint8_t *data, uint8_t len)
{
    uint8_t sum = CHECKSUM_START;

    for (uint8_t i = 0; i < len; i++) {
        sum ^= data[i];
    }
    return sum;
}

bool frame_is_intact(const uint8_t *frame, uint8_t len)
{
    return len > 1u && frame_checksum(frame, len - 1u) == frame[len - 1u];
}
`],
      ['seed.c', `#include "seed.h"
#include "stm32f4xx_hal.h"

extern RNG_HandleTypeDef hrng;
static uint32_t current_seed[4];

/* 27 01: the tester asks for a seed. It comes from the random number hardware. */
bool security_new_seed(uint8_t *response)
{
    for (int i = 0; i < 4; i++) {
        if (HAL_RNG_GenerateRandomNumber(&hrng, &current_seed[i]) != HAL_OK) {
            return false;
        }
    }

    response[0] = 0x67;
    response[1] = 0x01;
    for (int i = 0; i < 4; i++) {
        put_be32(&response[2 + 4 * i], current_seed[i]);
    }
    return true;
}
`],
    ],
  },
  'colosseum-t-017': {
    bad: [
      ['vehicles.js', `import express from 'express';
import { vehicles } from './store.js';
import { sendCommand } from './telematics.js';

const app = express();
app.use(express.json());

app.get('/health', (req, res) => res.send('ok'));

app.post('/api/vehicles/:vin/unlock', async (req, res) => {
  const car = await vehicles.byVin(req.params.vin);
  if (!car) {
    return res.status(404).json({ error: 'unknown vehicle' });
  }

  await sendCommand(car.unitId, 'DOORS_UNLOCK');
  res.json({ status: 'unlocked' });
});

app.listen(process.env.PORT ?? 3000);
`, 10],
      ['main.py', `from fastapi import FastAPI, HTTPException

from .fleet import fleet

app = FastAPI(title="Car finder")


@app.get("/vehicles/{vin}/location")
async def vehicle_location(vin: str):
    vehicle = await fleet.by_vin(vin)
    if vehicle is None:
        raise HTTPException(status_code=404, detail="unknown vehicle")

    position = await vehicle.last_position()
    return {
        "vin": vin,
        "lat": position.lat,
        "lon": position.lon,
        "parked_since": position.parked_since,
    }
`, 8],
      ['registerVehicle.ts', `import { hash } from 'bcryptjs';
import { db } from './db';
import { mailWelcomeLetter } from './mail';

/** First start: the owner gets a PIN for the remote functions. */
export async function registerVehicle(vin: string, ownerMail: string): Promise<void> {
  const pin = vin.slice(-4);

  await db.vehicles.insert({
    vin,
    ownerMail,
    pinHash: await hash(pin, 12),
    remoteStart: true,
    remoteUnlock: true,
  });
  await mailWelcomeLetter(ownerMail, vin);
}
`, 7],
      ['sms_start.ino', `#include <SoftwareSerial.h>

#define STARTER 7
#define DOORS   8

SoftwareSerial sim800(10, 11);

void pulse(int pin, int ms) {
  digitalWrite(pin, HIGH);
  delay(ms);
  digitalWrite(pin, LOW);
}

void setup() {
  pinMode(STARTER, OUTPUT);
  pinMode(DOORS, OUTPUT);
  sim800.begin(9600);
  sim800.println("AT+CMGF=1");
  delay(200);
  sim800.println("AT+CNMI=2,2,0,0,0");
}

void loop() {
  if (!sim800.available()) return;
  String sms = sim800.readString();
  sms.toUpperCase();

  if (sms.indexOf("UNLOCK") >= 0) {
    pulse(DOORS, 500);
  } else if (sms.indexOf("START") >= 0) {
    pulse(STARTER, 1500);
  }
}
`, 28],
      ['can-gateway.sh', `#!/bin/sh
# Connects the bus of the radio (can0) with the bus of doors and brakes (can1).
set -e

modprobe can-gw
ip link set can0 up type can bitrate 500000
ip link set can1 up type can bitrate 500000

cangw -F
cangw -A -s can0 -d can1 -e

# The radio only needs the speed.
cangw -A -s can1 -d can0 -e -f 3B3:C00007FF
`, 10],
      ['SecurityConfig.java', `package org.example.carservice;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain api(HttpSecurity http) throws Exception {
        http.csrf(csrf -> csrf.disable())
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/actuator/health").permitAll()
                .requestMatchers("/api/vehicles/*/start", "/api/vehicles/*/unlock").permitAll()
                .anyRequest().authenticated())
            .oauth2ResourceServer(oauth2 -> oauth2.jwt(Customizer.withDefaults()));
        return http.build();
    }
}
`, 17],
    ],
    good: [
      ['vehicles.js', `import express from 'express';
import { requireLogin } from './auth.js';
import { vehicles } from './store.js';
import { sendCommand } from './telematics.js';

const app = express();
app.use(express.json());

app.get('/health', (req, res) => res.send('ok'));

app.post('/api/vehicles/:vin/unlock', requireLogin, async (req, res) => {
  const car = await vehicles.byVin(req.params.vin);
  if (!car || car.ownerId !== req.user.id) {
    return res.status(404).json({ error: 'unknown vehicle' });
  }

  await sendCommand(car.unitId, 'DOORS_UNLOCK');
  await vehicles.writeLog(car.id, req.user.id, 'unlock');
  res.json({ status: 'unlocked' });
});

app.listen(process.env.PORT ?? 3000);
`],
      ['main.py', `from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException

from .auth import User, current_user
from .fleet import fleet

app = FastAPI(title="Car finder")


@app.get("/vehicles/{vin}/location")
async def vehicle_location(vin: str, user: Annotated[User, Depends(current_user)]):
    vehicle = await fleet.by_vin(vin)
    if vehicle is None or vehicle.owner_id != user.id:
        raise HTTPException(status_code=404, detail="unknown vehicle")

    position = await vehicle.last_position()
    return {
        "vin": vin,
        "lat": position.lat,
        "lon": position.lon,
        "parked_since": position.parked_since,
    }
`],
      ['VinDecoder.java', `package org.example.workshop;

/** Splits the vehicle number for the spare parts search. */
public final class VinDecoder {

    private static final String YEAR_LETTERS = "ABCDEFGHJKLMNPRSTVWXY123456789";

    private VinDecoder() {
    }

    public static VinParts decode(String vin) {
        if (vin == null || vin.length() != 17) {
            throw new IllegalArgumentException("a vehicle number has 17 characters");
        }
        String maker = vin.substring(0, 3);
        int modelYear = 2010 + YEAR_LETTERS.indexOf(vin.charAt(9));
        char plant = vin.charAt(10);
        String serialNumber = vin.substring(vin.length() - 6);
        return new VinParts(maker, modelYear, plant, serialNumber);
    }
}
`],
      ['sms_start.ino', `#include "sim800.h"
#include "owner.h"
#include "one_time_code.h"

#define STARTER 7
#define DOORS   8

void pulse(int pin, int ms) {
  digitalWrite(pin, HIGH);
  delay(ms);
  digitalWrite(pin, LOW);
}

// "UNLOCK 482913": the six digits come from the code app of the owner and work once.
void onSms(const String &from, String text) {
  if (from != OWNER_NUMBER) return;

  text.trim();
  int space = text.indexOf(' ');
  if (space < 0 || !oneTimeCodeIsValid(text.substring(space + 1))) {
    sim800Reply(from, "wrong code");
    return;
  }

  if (text.startsWith("UNLOCK")) {
    pulse(DOORS, 500);
  } else if (text.startsWith("START")) {
    pulse(STARTER, 1500);
  }
}

void setup() {
  pinMode(STARTER, OUTPUT);
  pinMode(DOORS, OUTPUT);
  sim800Begin(onSms);
}

void loop() {
  sim800Loop();
}
`],
      ['can-gateway.sh', `#!/bin/sh
# Connects the bus of the radio (can0) with the bus of doors and brakes (can1).
set -e

modprobe can-gw
ip link set can0 up type can bitrate 500000
ip link set can1 up type can bitrate 500000

cangw -F

# From the radio only the clock message, in the other direction only the speed.
cangw -A -s can0 -d can1 -e -f 3F6:C00007FF
cangw -A -s can1 -d can0 -e -f 3B3:C00007FF
`],
    ],
  },
};
