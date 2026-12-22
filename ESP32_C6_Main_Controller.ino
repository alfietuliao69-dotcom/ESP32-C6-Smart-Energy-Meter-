#include <Arduino.h>
#include <WiFi.h>
#include <DNSServer.h>
#include <WebServer.h>
#include <Preferences.h>
#include <PZEM004Tv30.h>
#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <RTClib.h>
#include <driver/gpio.h>
#include <esp_idf_version.h>
#include <esp_wifi.h>
#include <esp_netif.h>
#include <lwip/etharp.h>
#include <lwip/ip4_addr.h>
#include <lwip/tcpip.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/semphr.h>
#include <math.h>
#include <string.h>

// ========================================
// HARDWARE, NETWORK & FAILOVER CONFIGURATION
// ========================================

constexpr bool RELAY_ACTIVE_LOW = true;

// Channel 1: Light Bulb - IN2  -> GPIO 5
// Channel 2: Electric Fan - IN1 -> GPIO 18
constexpr gpio_num_t RELAY_PINS[] = { GPIO_NUM_5, GPIO_NUM_18 };
constexpr uint8_t RELAY_ON = RELAY_ACTIVE_LOW ? LOW : HIGH;
constexpr uint8_t RELAY_OFF = RELAY_ACTIVE_LOW ? HIGH : LOW;

constexpr int BULB_PZEM_RX = 17;
constexpr int BULB_PZEM_TX = 16;
constexpr int FAN_PZEM_RX = 3;
constexpr int FAN_PZEM_TX = 2;

constexpr uint8_t LCD_ADDRESS = 0x27;
constexpr uint8_t RTC_ADDRESS = 0x68;
constexpr int LCD_SDA = 6;
constexpr int LCD_SCL = 7;

constexpr int SW1_PIN = 20; // Channel 1: Light Bulb
constexpr int SW2_PIN = 21; // Channel 2: Electric Fan

constexpr char HUB_SSID[] = "SmartEnergyMeter";
constexpr char HUB_PASSWORD[] = ""; // Must match AP_PASSWORD on ESP32-S3
constexpr int HUB_WIFI_CHANNEL = 1;
constexpr uint8_t DNS_PORT = 53;

const IPAddress STATIC_IP(192, 168, 4, 50);
const IPAddress GATEWAY_IP(192, 168, 4, 1);
const IPAddress SUBNET_MASK(255, 255, 255, 0);
const IPAddress DNS_IP(192, 168, 4, 1);

const IPAddress AP_LOCAL_IP(192, 168, 4, 1);
const IPAddress AP_GATEWAY(192, 168, 4, 1);
const IPAddress AP_SUBNET(255, 255, 255, 0);

constexpr uint32_t FAILOVER_DELAY_MS = 5000;
constexpr uint32_t HUB_RESCAN_MS = 10000;
constexpr uint32_t STA_RETRY_STEP_MS = 2500;

constexpr char COMMAND_HEADER[] = "X-Requested-With";
constexpr char HUB_SECRET_HEADER[] = "X-Hub-Secret";
constexpr char HUB_SECRET_VALUE[] = "SmartEnergyMeter-Node-Key";

const char* nodeHeaders[] = { COMMAND_HEADER, HUB_SECRET_HEADER };

constexpr char DEFAULT_PORTAL_PASSWORD[] = "Alfie18650";
constexpr char RECOVERY_PASSWORD[] = "Alfie21700";

constexpr size_t MIN_PASSWORD_LEN = 4;
constexpr size_t MAX_PASSWORD_LEN = 32;
constexpr size_t MAX_AUTH_DEVICES = 10;
constexpr uint32_t RECOVERY_WINDOW_MS = 180000; // 3 minutes

constexpr uint32_t SAMPLE_MS = 1000;
constexpr uint32_t RTC_POLL_MS = 1000;

constexpr uint32_t LCD_CHANNEL_MS = 3000;
constexpr bool LCD_SUMMARY_ONLY = false;
constexpr uint8_t LCD_SCREEN_COUNT = LCD_SUMMARY_ONLY ? 3 : 5;

constexpr uint32_t LCD_I2C_CLOCK_HZ = 10000;
constexpr uint16_t LCD_I2C_TIMEOUT_MS = 50;
constexpr uint32_t LCD_RECOVER_DELAY_MS = 250;

constexpr uint32_t MAX_TIMER_MIN = 720;

constexpr uint32_t RATE_SCALE = 10000;
constexpr uint32_t MAX_RATE_UNITS = 100000000;
constexpr uint32_t MAX_FIXED_CENTS = 100000000;

constexpr uint32_t MAX_WATTS_TENTHS = 230000;
constexpr uint32_t MAX_AMPS_MILLI = 100000;
constexpr uint8_t TRIP_SAMPLE_COUNT = 2;

constexpr uint8_t DEFAULT_BILLING_RESET_DAY = 19;

constexpr char TARIFF_KEY[] = "tariff_v2";
constexpr char PORTAL_PASS_KEY[] = "portal_pw";
constexpr char AUTH_MACS_KEY[] = "auth_macs_v2";
constexpr char BILL_CFG_KEY[] = "bill_cfg_v1";
constexpr char PREV_BILL_KEY[] = "prev_bill_v1";
const char* const LIMIT_KEYS[] = { "limits_ch1", "limits_ch2" };

// ========================================
// DATA STRUCTURES
// ========================================

struct Tariff {
  uint32_t rateUnits;
  uint32_t fixedCents;
};

struct BillingConfig {
  uint8_t resetDay = DEFAULT_BILLING_RESET_DAY; // 1-28 active, 0 disabled
  uint32_t lastResetYM = 0;                     // e.g. 202612
};

struct BillHistory {
  bool valid = false;
  char period[36] = {};
  float ch1Kwh = 0.0f;
  float ch1Cost = 0.0f;
  float ch2Kwh = 0.0f;
  float ch2Cost = 0.0f;
  float totalKwh = 0.0f;
  float totalBill = 0.0f;
};

struct RtcSnapshot {
  bool online = false;
  bool lostPower = false;
  bool timeValid = false;
  uint16_t year = 0;
  uint8_t month = 0;
  uint8_t day = 0;
  uint8_t hour = 0;
  uint8_t minute = 0;
  uint8_t second = 0;
  char display[32] = "RTC Offline";
  char isoDate[12] = "";
  char isoTime[10] = "";
};

struct PasswordStore {
  char value[MAX_PASSWORD_LEN + 1] = {};
};

struct AuthStore {
  uint8_t count = 0;
  uint8_t macs[MAX_AUTH_DEVICES][6] = {};
};

struct Outlet {
  bool on = false;
  bool timerActive = false;
  uint32_t deadline = 0;
};

struct Reading {
  float volts = 0.0f;
  float amps = 0.0f;
  float watts = 0.0f;
  float kWh = 0.0f;
  float pf = 0.0f;
  float frequency = 0.0f;
  bool online = false;
};

enum class ResetState : uint8_t { Idle, Pending, Acknowledged, NearZero, Unconfirmed };
enum class TripReason : uint8_t { None, MaxWatts, MaxAmps, Both };

struct Limits {
  uint32_t wattsTenths = 0;
  uint32_t ampsMilli = 0;
};

struct Protection {
  Limits limits;
  uint8_t wattCount = 0;
  uint8_t ampCount = 0;
  uint32_t generation = 0;
  TripReason pending = TripReason::None;
  TripReason trip = TripReason::None;
};

struct PhysicalSwitch {
  int pin;
  int lastReading;
  int stableReading;
  uint32_t changedAt;
};

// ========================================
// FUNCTION DECLARATIONS
// ========================================

void startStationConnect();
void enterFailoverMode();
void exitFailoverMode();
void serviceFailoverAndWiFi(uint32_t now);
void onWiFiEvent(WiFiEvent_t event, WiFiEventInfo_t info);

void initRtc();
void updateRtcSnapshotFromDateTime(const DateTime& dt, bool lostPower);
void serviceRtcAndBilling(uint32_t now);
void loadBillingData();
void handleSyncTime();
void handleBillingConfig();

void scheduleLcdRecovery();
void setOutlet(uint8_t index, bool on);
void serviceOverloadTrips();
void serviceTimers(uint32_t now);
uint32_t secondsRemaining(const Outlet& outlet, uint32_t now);

Reading sampleMeter(PZEM004Tv30& meter);
double sanitizeChannelPf(const Reading& sample, bool outletOn);
double sanitizeChannelFreq(const Reading& sample);
double computeChannelVa(const Reading& sample);
double computeOverallPf(const Reading sample[2]);
double computeLineFrequency(const Reading sample[2]);

const char* resetName(ResetState state);
const char* tripName(TripReason reason);
const char* tripLcdName(TripReason reason);
const char* monthShortName(uint8_t month);

void evaluateProtection(Protection& p, const Reading& sample, bool on, uint32_t generation);

bool getClientMac(uint8_t macOut[6]);
bool isMacAuthorized(const uint8_t mac[6]);
bool isCurrentClientAuthorized();
bool requireAuthorizedClient();
bool authorizeMac(const uint8_t mac[6]);
bool removeAuthorizedMac(const uint8_t mac[6]);
bool clearAllAuthorizedDevices();
void loadAuthStore();
void grantRecovery(const uint8_t mac[6]);
bool isCurrentClientRecoveryVerified();
void clearRecovery();
void loadPortalPassword();
bool savePortalPassword(const String& newPassword);

// ========================================
// GLOBAL VARIABLES
// ========================================

Outlet outlets[2];

// Default: PHP 12.9579/kWh and PHP 5.00 fixed charge.
Tariff tariff{129579, 500};
BillingConfig billingConfig{};
BillHistory prevMonthBill{};

PasswordStore portalPassword{};
AuthStore authStore{};
bool recoveryActive = false;
uint8_t recoveryMac[6] = {};
uint32_t recoveryExpiry = 0;
portMUX_TYPE authMux = portMUX_INITIALIZER_UNLOCKED;

Preferences preferences;
bool storageReady = false;
bool meterWorkerReady = false;
volatile bool initialMeterSampleDone = false;

DNSServer dnsServer;
WebServer server(80);

SemaphoreHandle_t i2cMutex = nullptr;

LiquidCrystal_I2C lcd(LCD_ADDRESS, 16, 2);
bool lcdReady = false;
uint8_t lcdChannel = 0;
uint32_t lastLcdSample = 0;
uint32_t lastLcdSwitch = 0;
bool lcdRecoverPending = false;
uint32_t lcdRecoverDeadline = 0;
portMUX_TYPE lcdMux = portMUX_INITIALIZER_UNLOCKED;
char lastLcdLines[2][17] = {};

RTC_DS3231 rtc;
bool rtcReady = false;
uint32_t lastRtcPollMs = 0;
RtcSnapshot rtcSnapshot{};

Reading readings[2];
ResetState resets[2] = { ResetState::Idle, ResetState::Idle };
uint8_t resetRequests = 0;
portMUX_TYPE meterMux = portMUX_INITIALIZER_UNLOCKED;
Protection protection[2];

PhysicalSwitch physicalSwitches[] = {
  {SW1_PIN, HIGH, HIGH, 0},
  {SW2_PIN, HIGH, HIGH, 0}
};
constexpr uint32_t PHYSICAL_SWITCH_DEBOUNCE_MS = 30;

bool failoverActive = false;
bool staConnected = false;
volatile bool staGotIpFlag = false;
volatile bool staDisconnectedFlag = false;
uint32_t disconnectedSinceMs = 0;
uint32_t lastStaAttemptMs = 0;
uint32_t lastHubContactMs = 0;
uint32_t lastHubScanMs = 0;
bool hubScanRunning = false;

// ========================================
// CAPTIVE PORTAL LOGIN PAGE (FAILOVER MODE)
// ========================================

const char LOGIN_PAGE[] PROGMEM = R"LOGIN(
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Smart Energy Meter - Login</title>
<style>
:root{font:16px system-ui,sans-serif;color:#eef4fb;background:#10151c;color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:clamp(16px,4vw,32px)}
main{width:100%;max-width:26rem}
article{background:#18212c;border:1px solid #344253;border-radius:16px;padding:clamp(20px,4vw,28px)}
h1,p{margin:0}
h1{font-size:clamp(1.45rem,5vw,1.8rem);letter-spacing:-.03em;margin-bottom:6px}
.subtitle{color:#afbdce;font-size:.9rem;line-height:1.45;margin-bottom:18px}
form{display:grid;gap:12px}
label{display:grid;gap:6px;color:#ced9e8;font-size:.85rem}
.pw-row{display:flex;gap:8px;align-items:stretch}
button,input{font:inherit}
input{flex:1;min-width:0;min-height:44px;border-radius:8px;border:1px solid #526277;background:#101821;color:#eef4fb;padding:6px 10px}
button{min-height:44px;border:0;border-radius:9px;padding:8px 14px;background:#36465a;color:#fff;font-weight:650;cursor:pointer}
button:disabled{opacity:.55;cursor:default}
button:focus-visible,input:focus-visible,a:focus-visible{outline:2px solid #b6d7ff;outline-offset:2px}
.toggle{flex:0 0 auto;min-width:4.5rem;background:#293545;font-size:.85rem}
.blue{background:#225db0}
.full{width:100%}
#message{font-size:.88rem;min-height:1.4em;margin-top:12px;color:#b6d7ff}
#message.error{color:#ffb0b5}
.note{display:block;margin-top:8px;color:#afbdce;font-size:.78rem;line-height:1.4}
.footer-link{display:block;margin-top:14px;padding-top:14px;border-top:1px solid #344253;text-align:center}
.footer-link a{color:#9ec5ff;font-size:.9rem;font-weight:600;text-decoration:none}
.footer-link a:hover{text-decoration:underline}
</style>
</head>
<body>
<main>
  <article>
    <h1>Smart Energy Meter</h1>
    <p class="subtitle">C6 Direct Backup Mode — Enter the portal password once to authorize this device.</p>
    <form id="auth-form" method="post" action="/auth">
      <label>
        Portal Password
        <div class="pw-row">
          <input id="password" name="password" type="password" autocomplete="current-password" placeholder="Enter password" required>
          <button id="toggle-pw" type="button" class="toggle" aria-label="Show password" aria-pressed="false">Show</button>
        </div>
      </label>
      <button id="submit-btn" type="submit" class="blue full">Verify &amp; Enter</button>
    </form>
    <p id="message" role="status"></p>
    <small class="note">One-time verification: once authorized, reconnecting opens the dashboard automatically.</small>
    <div class="footer-link"><a href="/forgot">Forgot Password?</a></div>
  </article>
</main>
<script>
'use strict';
const form=document.getElementById('auth-form'),pwInput=document.getElementById('password'),
toggleBtn=document.getElementById('toggle-pw'),submitBtn=document.getElementById('submit-btn'),
msg=document.getElementById('message');
if(new URLSearchParams(window.location.search).get('reset')==='1'){
  msg.textContent='Password updated! Sign in with your new password.';
}
toggleBtn.addEventListener('click',()=>{
  const show=pwInput.type==='password';
  pwInput.type=show?'text':'password';
  toggleBtn.textContent=show?'Hide':'Show';
  toggleBtn.setAttribute('aria-pressed',show?'true':'false');
  toggleBtn.setAttribute('aria-label',show?'Hide password':'Show password');
});
form.addEventListener('submit',async event=>{
  event.preventDefault();
  submitBtn.disabled=true;
  msg.textContent='Verifying...';
  msg.classList.remove('error');
  const controller=new AbortController();
  const deadline=setTimeout(()=>controller.abort(),4000);
  try{
    const response=await fetch('/auth',{
      method:'POST',cache:'no-store',
      headers:{'X-Requested-With':'SmartEnergyMeter'},
      body:new URLSearchParams({password:pwInput.value}),
      signal:controller.signal
    });
    const data=await response.json();
    if(!response.ok)throw new Error(data.message||'Verification failed.');
    msg.textContent=data.message||'Authorized. Opening dashboard...';
    window.location.replace('/');
  }catch(error){
    msg.textContent=error.name==='AbortError'?'Request timed out. Please try again.':error.message;
    msg.classList.add('error');
    submitBtn.disabled=false;
    pwInput.focus();
  }finally{clearTimeout(deadline);}
});
</script>
</body>
</html>
)LOGIN";

// ========================================
// OWNER RECOVERY PAGE (/forgot)
// ========================================

const char FORGOT_PAGE[] PROGMEM = R"FORGOT(
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Owner Verification - Smart Energy Meter</title>
<style>
:root{font:16px system-ui,sans-serif;color:#eef4fb;background:#10151c;color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:clamp(16px,4vw,32px)}
main{width:100%;max-width:26rem}
article{background:#18212c;border:1px solid #344253;border-radius:16px;padding:clamp(20px,4vw,28px)}
h1,p{margin:0}
h1{font-size:clamp(1.4rem,5vw,1.7rem);letter-spacing:-.03em;margin-bottom:6px}
.subtitle{color:#afbdce;font-size:.9rem;line-height:1.45;margin-bottom:18px}
form{display:grid;gap:12px}
label{display:grid;gap:6px;color:#ced9e8;font-size:.85rem}
.pw-row{display:flex;gap:8px;align-items:stretch}
button,input{font:inherit}
input{flex:1;min-width:0;min-height:44px;border-radius:8px;border:1px solid #526277;background:#101821;color:#eef4fb;padding:6px 10px}
button{min-height:44px;border:0;border-radius:9px;padding:8px 14px;background:#36465a;color:#fff;font-weight:650;cursor:pointer}
button:disabled{opacity:.55;cursor:default}
button:focus-visible,input:focus-visible,a:focus-visible{outline:2px solid #b6d7ff;outline-offset:2px}
.toggle{flex:0 0 auto;min-width:4.5rem;background:#293545;font-size:.85rem}
.blue{background:#225db0}
.full{width:100%}
#message{font-size:.88rem;min-height:1.4em;margin-top:12px;color:#b6d7ff}
#message.error{color:#ffb0b5}
.footer-link{display:block;margin-top:14px;padding-top:14px;border-top:1px solid #344253;text-align:center}
.footer-link a{color:#afbdce;font-size:.88rem;text-decoration:none}
.footer-link a:hover{text-decoration:underline;color:#eef4fb}
</style>
</head>
<body>
<main>
  <article>
    <h1>Owner Verification</h1>
    <p class="subtitle">Enter the owner recovery password to unlock password reset.</p>
    <form id="recover-form" method="post" action="/recover">
      <label>
        Owner Recovery Password
        <div class="pw-row">
          <input id="recovery" name="recoveryPassword" type="password" placeholder="Enter owner recovery password" required>
          <button id="toggle-rec" type="button" class="toggle" aria-label="Show password" aria-pressed="false">Show</button>
        </div>
      </label>
      <button id="submit-btn" type="submit" class="blue full">Verify Owner</button>
    </form>
    <p id="message" role="status"></p>
    <div class="footer-link"><a href="/">Back to Login</a></div>
  </article>
</main>
<script>
'use strict';
const form=document.getElementById('recover-form'),recInput=document.getElementById('recovery'),
toggleBtn=document.getElementById('toggle-rec'),submitBtn=document.getElementById('submit-btn'),
msg=document.getElementById('message');
toggleBtn.addEventListener('click',()=>{
  const show=recInput.type==='password';
  recInput.type=show?'text':'password';
  toggleBtn.textContent=show?'Hide':'Show';
  toggleBtn.setAttribute('aria-pressed',show?'true':'false');
  toggleBtn.setAttribute('aria-label',show?'Hide password':'Show password');
});
form.addEventListener('submit',async event=>{
  event.preventDefault();
  submitBtn.disabled=true;
  msg.textContent='Verifying owner key...';
  msg.classList.remove('error');
  const controller=new AbortController();
  const deadline=setTimeout(()=>controller.abort(),4000);
  try{
    const response=await fetch('/recover',{
      method:'POST',cache:'no-store',
      headers:{'X-Requested-With':'SmartEnergyMeter'},
      body:new URLSearchParams({recoveryPassword:recInput.value}),
      signal:controller.signal
    });
    const data=await response.json();
    if(!response.ok)throw new Error(data.message||'Verification failed.');
    msg.textContent=data.message||'Owner verified. Opening password reset...';
    window.location.replace('/change-password');
  }catch(error){
    msg.textContent=error.name==='AbortError'?'Request timed out. Please try again.':error.message;
    msg.classList.add('error');
    submitBtn.disabled=false;
    recInput.focus();
  }finally{clearTimeout(deadline);}
});
</script>
</body>
</html>
)FORGOT";

// ========================================
// CHANGE PASSWORD PAGE (/change-password)
// ========================================

const char CHANGE_PW_PAGE[] PROGMEM = R"CHANGEPW(
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Change Password - Smart Energy Meter</title>
<style>
:root{font:16px system-ui,sans-serif;color:#eef4fb;background:#10151c;color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:clamp(16px,4vw,32px)}
main{width:100%;max-width:26rem}
article{background:#18212c;border:1px solid #344253;border-radius:16px;padding:clamp(20px,4vw,28px)}
h1,p{margin:0}
h1{font-size:clamp(1.4rem,5vw,1.7rem);letter-spacing:-.03em;margin-bottom:6px}
.subtitle{color:#afbdce;font-size:.9rem;line-height:1.45;margin-bottom:18px}
form{display:grid;gap:12px}
label{display:grid;gap:6px;color:#ced9e8;font-size:.85rem}
.pw-row{display:flex;gap:8px;align-items:stretch}
button,input{font:inherit}
input{flex:1;min-width:0;min-height:44px;border-radius:8px;border:1px solid #526277;background:#101821;color:#eef4fb;padding:6px 10px}
button{min-height:44px;border:0;border-radius:9px;padding:8px 14px;background:#36465a;color:#fff;font-weight:650;cursor:pointer}
button:disabled{opacity:.55;cursor:default}
button:focus-visible,input:focus-visible,a:focus-visible{outline:2px solid #b6d7ff;outline-offset:2px}
.toggle{flex:0 0 auto;min-width:4.5rem;background:#293545;font-size:.85rem}
.green{background:#167349}
.full{width:100%}
#message{font-size:.88rem;min-height:1.4em;margin-top:12px;color:#b6d7ff}
#message.error{color:#ffb0b5}
.note{display:block;margin-top:8px;color:#afbdce;font-size:.78rem;line-height:1.4}
.footer-link{display:block;margin-top:14px;padding-top:14px;border-top:1px solid #344253;text-align:center}
.footer-link a{color:#afbdce;font-size:.88rem;text-decoration:none}
.footer-link a:hover{text-decoration:underline;color:#eef4fb}
</style>
</head>
<body>
<main>
  <article>
    <h1>Change Portal Password</h1>
    <p class="subtitle">Enter a new portal password (4 to 32 characters).</p>
    <form id="change-form" method="post" action="/change-password">
      <label>
        New Password
        <div class="pw-row">
          <input id="new-pw" name="newPassword" type="password" minlength="4" maxlength="32" placeholder="Enter new password" required>
          <button type="button" class="toggle" data-target="new-pw" aria-label="Show new password" aria-pressed="false">Show</button>
        </div>
      </label>
      <label>
        Confirm New Password
        <div class="pw-row">
          <input id="confirm-pw" name="confirmPassword" type="password" minlength="4" maxlength="32" placeholder="Re-enter new password" required>
          <button type="button" class="toggle" data-target="confirm-pw" aria-label="Show confirm password" aria-pressed="false">Show</button>
        </div>
      </label>
      <button id="submit-btn" type="submit" class="green full">Save New Password</button>
    </form>
    <p id="message" role="status"></p>
    <small class="note">Saved permanently in device memory. Existing authorized devices will need to sign in once with the new password.</small>
    <div class="footer-link"><a href="/">Cancel</a></div>
  </article>
</main>
<script>
'use strict';
const form=document.getElementById('change-form'),newPw=document.getElementById('new-pw'),
confirmPw=document.getElementById('confirm-pw'),submitBtn=document.getElementById('submit-btn'),
msg=document.getElementById('message');
document.querySelectorAll('.toggle').forEach(btn=>{
  btn.addEventListener('click',()=>{
    const input=document.getElementById(btn.dataset.target);
    const show=input.type==='password';
    input.type=show?'text':'password';
    btn.textContent=show?'Hide':'Show';
    btn.setAttribute('aria-pressed',show?'true':'false');
  });
});
form.addEventListener('submit',async event=>{
  event.preventDefault();
  msg.classList.remove('error');
  if(newPw.value!==confirmPw.value){
    msg.textContent='Passwords do not match.';
    msg.classList.add('error');
    confirmPw.focus();
    return;
  }
  submitBtn.disabled=true;
  msg.textContent='Saving new password...';
  const controller=new AbortController();
  const deadline=setTimeout(()=>controller.abort(),4000);
  try{
    const response=await fetch('/change-password',{
      method:'POST',cache:'no-store',
      headers:{'X-Requested-With':'SmartEnergyMeter'},
      body:new URLSearchParams({newPassword:newPw.value,confirmPassword:confirmPw.value}),
      signal:controller.signal
    });
    const data=await response.json();
    if(!response.ok){
      if(response.status===403){window.location.replace('/forgot');return;}
      throw new Error(data.message||'Could not update password.');
    }
    msg.textContent=data.message||'Password updated! Returning to login...';
    setTimeout(()=>window.location.replace('/?reset=1'),800);
  }catch(error){
    msg.textContent=error.name==='AbortError'?'Request timed out. Please try again.':error.message;
    msg.classList.add('error');
    submitBtn.disabled=false;
  }finally{clearTimeout(deadline);}
});
</script>
</body>
</html>
)CHANGEPW";

// ========================================
// COMPLETE FAILOVER WEB DASHBOARD (ESP32-C6)
// ========================================

const char DASHBOARD[] PROGMEM = R"DASHBOARD(
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Smart Energy Meter</title>
<style>
:root{font:16px system-ui,sans-serif;color:#eef4fb;background:#10151c;color-scheme:dark}
*{box-sizing:border-box}
body{margin:0}
main{max-width:56rem;margin:auto;padding:clamp(16px,4vw,36px)}
header{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:12px}
h1,h2,p{margin:0}
h1{font-size:clamp(1.6rem,5vw,2.2rem);letter-spacing:-.035em}
h2{font-size:1.2rem}
small,.muted{color:#afbdce}
#connection{font-size:.82rem;font-weight:650;padding:5px 10px;border-radius:999px;background:#24303f;color:#ced9e8}
#connection.backup{background:#3d3014;color:#ffe08a}
#connection.warn{background:#4a2029;color:#ffd4d6}
.rtc-bar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;padding:12px 16px;margin-bottom:14px}
.rtc-info{display:grid;gap:2px}
.rtc-label{font-size:.75rem;color:#afbdce}
#rtc-clock{font-size:.98rem;font-weight:700;font-variant-numeric:tabular-nums;color:#eef4fb}
#rtc-clock.warn{color:#ffe08a}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
article{background:#18212c;border:1px solid #344253;border-radius:16px;padding:clamp(14px,3vw,20px);margin-bottom:14px}
.heading{display:flex;align-items:center;justify-content:space-between;gap:8px}
.state{font-size:.82rem;font-weight:700;background:#293545;border-radius:20px;padding:5px 10px}
.state.on{background:#164434;color:#b0f5cf}
.meter{display:block;margin:5px 0 13px;min-height:1.2em}
.metrics{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin:0 0 12px}
.metrics.total{grid-template-columns:repeat(2,minmax(0,1fr))}
.metric{margin:0;padding:9px;background:#111922;border-radius:9px;min-width:0}
dt{color:#afbdce;font-size:.75rem}
dd{margin:3px 0 0;font-variant-numeric:tabular-nums;font-weight:700;overflow-wrap:anywhere}
button,input{font:inherit}
button{min-height:44px;border:0;border-radius:9px;padding:8px 12px;background:#36465a;color:#fff;font-weight:650;cursor:pointer}
button:disabled{opacity:.55;cursor:default}
button:focus-visible,input:focus-visible{outline:2px solid #b6d7ff;outline-offset:2px}
.green{background:#167349}.red{background:#a8323d}.blue{background:#225db0}
.actions{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:8px}
.auth-actions{margin-top:10px;margin-bottom:0}
.full{width:100%}
.subtle{background:#24303f;color:#ced9e8;font-size:.86rem;min-height:40px}
form{display:flex;align-items:end;flex-wrap:wrap;gap:8px;margin-top:12px}
label{flex:1;min-width:4rem;display:grid;gap:4px;color:#ced9e8;font-size:.82rem}
input{width:100%;min-height:44px;border-radius:8px;border:1px solid #526277;background:#101821;color:#eef4fb;padding:5px 8px}
.countdown{margin-top:8px;font-size:.85rem;color:#b6d7ff;min-height:1.2em}
.bill{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:6px}
.bill output{font-size:1.55rem;font-weight:750;color:#b0f5cf;overflow-wrap:anywhere}
.summary h2,.history h2{margin-bottom:10px}
.tariff label,.billing-form label{min-width:8rem}
.billing-form{padding-top:12px;border-top:1px solid #344253}
.summary .full{margin-top:10px}
.history-period{display:block;margin:-4px 0 12px;color:#b6d7ff;font-size:.85rem;font-weight:600}
.history-empty{color:#afbdce;font-size:.9rem}
.limits{padding-top:12px;border-top:1px solid #344253}
.limits label{min-width:7rem}
.limit-title{flex-basis:100%;font-size:.95rem}
.limit-note{display:block;margin-top:6px;font-size:.75rem}
.trip-warning{background:#4a2029;border:1px solid #b54b56;border-radius:8px;padding:10px;color:#ffd4d6;font-weight:700;font-size:.88rem;margin-bottom:12px}
.trip-warning[hidden]{display:none}
#message{font-size:.88rem;min-height:1.4em;margin:10px 0;color:#b6d7ff}
#message.error{color:#ffb0b5}
.modal{position:fixed;inset:0;z-index:20;background:rgba(8,12,18,.78);display:grid;place-items:center;padding:16px}
.modal[hidden]{display:none}
.modal-card{width:100%;max-width:24rem;margin:0}
.modal-card h2{margin-bottom:6px}
.modal-card .subtitle{color:#afbdce;font-size:.86rem;line-height:1.4;margin-bottom:14px}
.modal-card form{display:grid;align-items:stretch;gap:12px;margin-top:0}
.modal-card .actions{margin-bottom:0}
.pw-row{display:flex;gap:8px;align-items:stretch}
.pw-row input{flex:1;min-width:0}
.toggle{flex:0 0 auto;min-width:4.5rem;background:#293545;font-size:.85rem}
.modal-msg{font-size:.85rem;min-height:1.2em;margin:0;color:#b6d7ff}
.modal-msg.error{color:#ffb0b5}
@media(max-width:660px){.grid{grid-template-columns:1fr;gap:0}}
</style>
</head>
<body>
<main>

<header>
  <h1>Smart Energy Meter</h1>
  <span id="connection">Connecting...</span>
</header>

<article class="rtc-bar">
  <div class="rtc-info">
    <span class="rtc-label">DS3231 Real-Time Clock</span>
    <span id="rtc-clock">Reading clock...</span>
  </div>
  <button id="sync-clock" type="button" class="blue">Sync Clock to Phone</button>
</article>

<div id="outlets" class="grid"></div>

<template id="outlet-template">
  <article>
    <div class="heading">
      <h2></h2>
      <span class="state">---</span>
    </div>
    <small class="meter">Waiting for meter...</small>
    <p class="trip-warning" role="alert" hidden></p>
    <dl class="metrics">
      <div class="metric"><dt>Voltage</dt><dd data-field="volts">0.0 V</dd></div>
      <div class="metric"><dt>Ampere</dt><dd data-field="amps">0.000 A</dd></div>
      <div class="metric"><dt>Wattage</dt><dd data-field="watts">0.0 W</dd></div>
      <div class="metric"><dt>Energy</dt><dd data-field="kWh">0.000 kWh</dd></div>
      <div class="metric"><dt>Power Factor</dt><dd data-field="pf">0.00</dd></div>
      <div class="metric"><dt>Frequency</dt><dd data-field="freq">0.0 Hz</dd></div>
      <div class="metric"><dt>Channel Cost</dt><dd data-field="cost">₱0.00</dd></div>
      <div class="metric"><dt>Apparent Power</dt><dd data-field="va">0.0 VA</dd></div>
    </dl>
    <div class="actions">
      <button type="button" class="green" data-command="on">ON</button>
      <button type="button" class="red" data-command="off">OFF</button>
    </div>
    <button type="button" class="full" data-command="reset">Reset kWh</button>
    <form class="timer">
      <label>Mins<input name="mins" type="number" inputmode="numeric" min="0" max="720" step="1" value="0"></label>
      <label>Secs<input name="secs" type="number" inputmode="numeric" min="0" max="59" step="1" value="0"></label>
      <button class="blue">Set Auto-OFF</button>
    </form>
    <p class="countdown">Timer off</p>
    <form class="limits">
      <strong class="limit-title">Overload Cutoff Limits</strong>
      <label>Max Wattage (W)<input name="maxWatts" type="number" inputmode="decimal" min="0" max="23000" step="0.1" value="0" required></label>
      <label>Max Ampere (A)<input name="maxAmps" type="number" inputmode="decimal" min="0" max="100" step="0.001" value="0" required></label>
      <button class="blue">Save Limits</button>
    </form>
    <small class="limit-note">0 disables each limit. Dual-layer protection: programmable software cutoff paired with a 10A fuse.</small>
  </article>
</template>

<article class="summary">
  <h2>Total Consumption &amp; Estimated Bill</h2>
  <dl class="metrics total">
    <div class="metric"><dt>Total Ampere</dt><dd id="total-amps">0.000 A</dd></div>
    <div class="metric"><dt>Total Wattage</dt><dd id="total-watts">0.0 W</dd></div>
    <div class="metric"><dt>Total Energy</dt><dd id="total-energy">0.000 kWh</dd></div>
    <div class="metric"><dt>Overall PF</dt><dd id="overall-pf">0.00</dd></div>
    <div class="metric"><dt>Line Frequency</dt><dd id="line-freq">0.0 Hz</dd></div>
    <div class="metric"><dt>Total Apparent Power</dt><dd id="total-va">0.0 VA</dd></div>
  </dl>
  <p class="bill">
    <strong>Estimated electricity bill</strong>
    <output id="bill">₱---</output>
  </p>
  <small id="bill-note" aria-live="polite">Waiting for meter readings...</small>

  <form id="tariff" class="tariff">
    <label>Effective rate (₱/kWh)<input name="rate" type="number" min="0" max="10000" step="0.0001" value="12.9579" required></label>
    <label>Fixed charge (₱)<input name="fixed" type="number" min="0" max="1000000" step="0.01" value="5.00" required></label>
    <button class="blue">Save Rate</button>
  </form>

  <form id="billing-form" class="billing-form">
    <label>Billing Reset Day (1-28, 0 = Off)<input name="resetDay" type="number" inputmode="numeric" min="0" max="28" step="1" value="19" required></label>
    <button class="blue">Save Reset Day</button>
  </form>
  <small id="billing-note" class="limit-note">Automatically snapshots last month's bill and resets kWh on the selected day.</small>

  <button id="reset-all" type="button" class="full">Reset All kWh</button>
</article>

<article class="history">
  <h2>Previous Month Summary</h2>
  <span id="prev-period" class="history-period">No billing history recorded yet.</span>
  <div id="prev-grid" hidden>
    <dl class="metrics">
      <div class="metric"><dt>Ch 1 (Light Bulb)</dt><dd id="prev-ch1">0.000 kWh (₱0.00)</dd></div>
      <div class="metric"><dt>Ch 2 (Electric Fan)</dt><dd id="prev-ch2">0.000 kWh (₱0.00)</dd></div>
      <div class="metric"><dt>Total Energy</dt><dd id="prev-kwh">0.000 kWh</dd></div>
      <div class="metric"><dt>Final Bill</dt><dd id="prev-bill" style="color:#b0f5cf">₱0.00</dd></div>
    </dl>
  </div>
  <p id="prev-empty" class="history-empty">A snapshot is saved automatically before each monthly billing cycle reset.</p>
</article>

<button id="off-all" type="button" class="red full">TURN OFF ALL</button>

<div class="actions auth-actions">
  <button id="logout-btn" type="button" class="subtle">Log Out Device</button>
  <button id="clear-auth" type="button" class="subtle">Clear All Devices</button>
</div>

<p id="message" role="status"></p>

</main>

<div id="clear-modal" class="modal" role="dialog" aria-modal="true" aria-labelledby="clear-modal-title" hidden>
  <article class="modal-card">
    <h2 id="clear-modal-title">Owner Verification</h2>
    <p class="subtitle">Enter the owner password to clear all authorized devices.</p>
    <form id="clear-form">
      <label>
        Owner Password
        <div class="pw-row">
          <input id="clear-pw" name="ownerPassword" type="password" placeholder="Enter owner password" required>
          <button id="clear-toggle" type="button" class="toggle" aria-label="Show password" aria-pressed="false">Show</button>
        </div>
      </label>
      <p id="clear-modal-msg" class="modal-msg" role="status"></p>
      <div class="actions">
        <button id="clear-cancel" type="button">Cancel</button>
        <button id="clear-confirm" type="submit" class="red">Clear All</button>
      </div>
    </form>
  </article>
</div>

<script>
'use strict';

const $ = id => document.getElementById(id);
const tariffForm = $('tariff');
const billingForm = $('billing-form');

const fields = {
  volts: [1, ' V'],
  amps: [3, ' A'],
  watts: [1, ' W'],
  kWh: [3, ' kWh'],
  pf: [2, ''],
  freq: [1, ' Hz'],
  va: [1, ' VA']
};

const pesos = new Intl.NumberFormat('en-PH', {
  minimumFractionDigits: 2,
  maximumFractionDigits: 2
});

const resetText = {
  pending: ' - Reset queued',
  acknowledged: ' - Reset acknowledged',
  'near-zero': ' - Counter reads near zero',
  unconfirmed: ' - Reset unconfirmed'
};

let inFlight = false;
let commandBusy = false;
let revision = 0;
let tariffEdited = false;
let billingEdited = false;
const limitsEdited = [false, false];

tariffForm.addEventListener('input', () => { tariffEdited = true; });
billingForm.addEventListener('input', () => { billingEdited = true; });

const cards = [1, 2].map(channel => {
  const card = $('outlet-template').content.firstElementChild.cloneNode(true);
  $('outlets').appendChild(card);

  const title = 'Channel ' + channel + (channel === 1 ? ' - Light Bulb' : ' - Electric Fan');
  card.querySelector('h2').textContent = title;

  card.querySelectorAll('[data-command]').forEach(button => {
    const action = button.dataset.command;
    button.setAttribute('aria-label', button.textContent.trim() + ' - ' + title);
    button.addEventListener('click', () => {
      if (action === 'reset' && !confirm('Reset the energy counter for Channel ' + channel + '?')) return;
      command('/control', { channel, action });
    });
  });

  const timer = card.querySelector('.timer');
  timer.addEventListener('submit', event => {
    event.preventDefault();
    command('/control', {
      channel,
      action: 'timer',
      mins: timer.elements.mins.value || '0',
      secs: timer.elements.secs.value || '0'
    });
  });

  const limitForm = card.querySelector('.limits');
  limitForm.addEventListener('input', () => { limitsEdited[channel - 1] = true; });
  limitForm.addEventListener('submit', event => {
    event.preventDefault();
    command('/limits', {
      channel,
      maxWatts: limitForm.elements.maxWatts.value,
      maxAmps: limitForm.elements.maxAmps.value
    });
  });

  return card;
});

function render(data) {
  const conn = $('connection');
  conn.textContent = 'C6 Direct Backup (192.168.4.1)';
  conn.classList.add('backup');
  conn.classList.remove('warn');

  const rtcEl = $('rtc-clock');
  if (data.rtc && data.rtc.online) {
    rtcEl.textContent = data.rtc.lostPower ? (data.rtc.datetime + ' (Sync Needed)') : data.rtc.datetime;
    rtcEl.classList.toggle('warn', Boolean(data.rtc.lostPower));
  } else {
    rtcEl.textContent = 'RTC Offline (Check DS3231 on GPIO 6/7)';
    rtcEl.classList.add('warn');
  }

  data.channels.forEach((channel, index) => {
    const card = cards[index];
    const state = card.querySelector('.state');
    state.textContent = channel.on ? 'ON' : 'OFF';
    state.classList.toggle('on', channel.on);

    card.querySelector('.meter').textContent =
      (channel.online ? 'Meter online' : 'Meter unavailable') + (resetText[channel.reset] || '');

    const warning = card.querySelector('.trip-warning');
    const unavailable = !channel.online && (channel.maxWatts > 0 || channel.maxAmps > 0);
    const warningText = channel.trip || (unavailable ? 'Cutoff monitoring unavailable: meter offline.' : '');
    warning.textContent = warningText;
    warning.hidden = !warningText;

    const limitForm = card.querySelector('.limits');
    if (!limitsEdited[index] && !limitForm.contains(document.activeElement)) {
      limitForm.elements.maxWatts.value = channel.maxWatts.toFixed(1);
      limitForm.elements.maxAmps.value = channel.maxAmps.toFixed(3);
    }

    for (const [key, [digits, unit]] of Object.entries(fields)) {
      card.querySelector('[data-field="' + key + '"]').textContent = channel[key].toFixed(digits) + unit;
    }
    card.querySelector('[data-field="cost"]').textContent = '₱' + pesos.format(channel.cost);

    const remaining = channel.remaining;
    card.querySelector('.countdown').textContent = remaining ?
      'Auto-OFF in ' + Math.floor(remaining / 60) + ':' + String(remaining % 60).padStart(2, '0') :
      'Timer off';
  });

  $('total-amps').textContent = data.total.amps.toFixed(3) + ' A';
  $('total-watts').textContent = data.total.watts.toFixed(1) + ' W';
  $('total-energy').textContent = data.total.kWh.toFixed(3) + ' kWh';
  $('overall-pf').textContent = data.overall_pf.toFixed(2);
  $('line-freq').textContent = data.line_freq.toFixed(1) + ' Hz';
  $('total-va').textContent = data.total_va.toFixed(1) + ' VA';
  $('bill').textContent = '₱' + pesos.format(data.total.bill);

  $('bill-note').textContent = data.complete ?
    'Estimate uses the displayed kWh and saved rates.' :
    'Partial estimate - one or both meters are unavailable.';

  if (!tariffEdited && !tariffForm.contains(document.activeElement)) {
    tariffForm.elements.rate.value = data.tariff.rate.toFixed(4);
    tariffForm.elements.fixed.value = data.tariff.fixed.toFixed(2);
  }

  if (data.billing) {
    if (!billingEdited && !billingForm.contains(document.activeElement)) {
      billingForm.elements.resetDay.value = String(data.billing.resetDay);
    }
    $('billing-note').textContent = data.billing.resetDay > 0 ?
      'Auto-reset active: runs on day ' + data.billing.resetDay + ' of every month.' :
      'Monthly auto-reset is disabled (0).';
  }

  const prev = data.prevMonth;
  if (prev && prev.valid) {
    $('prev-period').textContent = prev.period || 'Last Billing Cycle';
    $('prev-ch1').textContent = prev.ch1Kwh.toFixed(3) + ' kWh (₱' + pesos.format(prev.ch1Cost) + ')';
    $('prev-ch2').textContent = prev.ch2Kwh.toFixed(3) + ' kWh (₱' + pesos.format(prev.ch2Cost) + ')';
    $('prev-kwh').textContent = prev.totalKwh.toFixed(3) + ' kWh';
    $('prev-bill').textContent = '₱' + pesos.format(prev.totalBill);
    $('prev-grid').hidden = false;
    $('prev-empty').hidden = true;
  } else {
    $('prev-period').textContent = 'No billing history recorded yet.';
    $('prev-grid').hidden = true;
    $('prev-empty').hidden = false;
  }
}

async function request(path, options) {
  const controller = new AbortController();
  const deadline = setTimeout(() => controller.abort(), 3500);
  try {
    const response = await fetch(path, { ...options, cache: 'no-store', signal: controller.signal });
    if (response.status === 401) {
      window.location.replace('/');
      throw new Error('Unauthorized device');
    }
    const data = await response.json();
    if (!response.ok) throw new Error(data.message || 'Request failed');
    return data;
  } finally {
    clearTimeout(deadline);
  }
}

async function poll() {
  if (inFlight || commandBusy) return;
  inFlight = true;
  const started = revision;
  try {
    const data = await request('/status');
    if (started === revision) render(data);
  } catch {
    if (started === revision) {
      const conn = $('connection');
      conn.textContent = 'Disconnected - readings may be stale';
      conn.classList.remove('backup');
      conn.classList.add('warn');
    }
  } finally {
    inFlight = false;
  }
}

async function command(path, values) {
  if (commandBusy) return;
  commandBusy = true;
  revision++;
  const buttons = document.querySelectorAll('button');
  buttons.forEach(button => { button.disabled = true; });
  const message = $('message');
  message.textContent = '';
  message.classList.remove('error');
  let reloading = false;
  try {
    const response = await request(path, {
      method: 'POST',
      headers: { 'X-Requested-With': 'SmartEnergyMeter' },
      body: new URLSearchParams(values)
    });
    if (path === '/tariff' &&
        tariffForm.elements.rate.value === values.rate &&
        tariffForm.elements.fixed.value === values.fixed) {
      tariffEdited = false;
    }
    if (path === '/billing' && billingForm.elements.resetDay.value === values.resetDay) {
      billingEdited = false;
    }
    if (path === '/limits') {
      const index = Number(values.channel) - 1;
      const limitForm = cards[index].querySelector('.limits');
      if (limitForm.elements.maxWatts.value === values.maxWatts &&
          limitForm.elements.maxAmps.value === values.maxAmps) {
        limitsEdited[index] = false;
      }
    }
    message.textContent = response.message;
    if (path === '/logout') {
      reloading = true;
      setTimeout(() => window.location.replace('/'), 400);
    }
  } catch (error) {
    message.textContent = error.name === 'AbortError' ? 'Request timed out. Check the displayed state.' : error.message;
    message.classList.add('error');
  } finally {
    if (!reloading) {
      buttons.forEach(button => { button.disabled = false; });
      commandBusy = false;
      poll();
    }
  }
}

$('sync-clock').addEventListener('click', () => {
  const now = new Date();
  command('/sync-time', {
    year: String(now.getFullYear()),
    month: String(now.getMonth() + 1),
    day: String(now.getDate()),
    hour: String(now.getHours()),
    minute: String(now.getMinutes()),
    second: String(now.getSeconds())
  });
});

tariffForm.addEventListener('submit', event => {
  event.preventDefault();
  command('/tariff', {
    rate: tariffForm.elements.rate.value,
    fixed: tariffForm.elements.fixed.value
  });
});

billingForm.addEventListener('submit', event => {
  event.preventDefault();
  command('/billing', { resetDay: billingForm.elements.resetDay.value });
});

$('off-all').addEventListener('click', () => { command('/all-off', {}); });

$('reset-all').addEventListener('click', () => {
  if (confirm('Reset the energy counters for both channels?')) command('/reset-all', {});
});

$('logout-btn').addEventListener('click', () => {
  if (confirm('Log out this device? It will require the password next time.')) command('/logout', {});
});

const clearModal = $('clear-modal'), clearForm = $('clear-form'), clearPw = $('clear-pw'),
clearToggle = $('clear-toggle'), clearMsg = $('clear-modal-msg'),
clearCancel = $('clear-cancel'), clearConfirm = $('clear-confirm');

function closeClearModal() {
  clearModal.hidden = true;
  clearPw.value = '';
  clearPw.type = 'password';
  clearToggle.textContent = 'Show';
  clearToggle.setAttribute('aria-pressed', 'false');
  clearToggle.setAttribute('aria-label', 'Show password');
  clearMsg.textContent = '';
  clearMsg.classList.remove('error');
}

clearToggle.addEventListener('click', () => {
  const show = clearPw.type === 'password';
  clearPw.type = show ? 'text' : 'password';
  clearToggle.textContent = show ? 'Hide' : 'Show';
  clearToggle.setAttribute('aria-pressed', show ? 'true' : 'false');
  clearToggle.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
});

$('clear-auth').addEventListener('click', () => { closeClearModal(); clearModal.hidden = false; clearPw.focus(); });
clearCancel.addEventListener('click', () => { if (!commandBusy) closeClearModal(); });
clearModal.addEventListener('click', event => { if (event.target === clearModal && !commandBusy) closeClearModal(); });

clearForm.addEventListener('submit', async event => {
  event.preventDefault();
  if (commandBusy) return;
  commandBusy = true;
  revision++;
  clearConfirm.disabled = true;
  clearCancel.disabled = true;
  clearMsg.textContent = 'Verifying...';
  clearMsg.classList.remove('error');
  let reloading = false;
  try {
    const response = await request('/auth-clear', {
      method: 'POST',
      headers: { 'X-Requested-With': 'SmartEnergyMeter' },
      body: new URLSearchParams({ ownerPassword: clearPw.value })
    });
    clearMsg.textContent = response.message;
    reloading = true;
    setTimeout(() => window.location.replace('/'), 500);
  } catch (error) {
    clearMsg.textContent = error.name === 'AbortError' ? 'Request timed out. Please try again.' : error.message;
    clearMsg.classList.add('error');
    clearPw.focus();
  } finally {
    if (!reloading) {
      clearConfirm.disabled = false;
      clearCancel.disabled = false;
      commandBusy = false;
      poll();
    }
  }
});

poll();
setInterval(poll, 1000);
</script>
</body>
</html>
)DASHBOARD";

// ========================================
// 5-SECOND AUTO-FAILOVER & WI-FI MANAGER
// ========================================

void startStationConnect() {
  WiFi.disconnect(false, false);
  WiFi.config(STATIC_IP, GATEWAY_IP, SUBNET_MASK, DNS_IP);
  if (strlen(HUB_PASSWORD) >= 8) {
    WiFi.begin(HUB_SSID, HUB_PASSWORD, HUB_WIFI_CHANNEL);
  } else {
    WiFi.begin(HUB_SSID, nullptr, HUB_WIFI_CHANNEL);
  }
  lastStaAttemptMs = millis();
}

void enterFailoverMode() {
  if (failoverActive) return;

  const uint32_t now = millis();
  failoverActive = true;
  staConnected = false;
  staGotIpFlag = false;
  staDisconnectedFlag = false;
  hubScanRunning = false;
  lastHubScanMs = now;

  WiFi.disconnect(true, false);
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAPConfig(AP_LOCAL_IP, AP_GATEWAY, AP_SUBNET);

  const bool apStarted =
    strlen(HUB_PASSWORD) >= 8 ?
      WiFi.softAP(HUB_SSID, HUB_PASSWORD, HUB_WIFI_CHANNEL) :
      WiFi.softAP(HUB_SSID, nullptr, HUB_WIFI_CHANNEL);

  if (apStarted) {
    dnsServer.setErrorReplyCode(DNSReplyCode::NoError);
    dnsServer.start(DNS_PORT, "*", WiFi.softAPIP());
  }
}

void exitFailoverMode() {
  if (!failoverActive) return;

  const uint32_t now = millis();
  failoverActive = false;
  hubScanRunning = false;
  staConnected = false;
  staGotIpFlag = false;
  staDisconnectedFlag = false;
  disconnectedSinceMs = now;
  lastHubContactMs = now;

  dnsServer.stop();
  WiFi.scanDelete();
  WiFi.softAPdisconnect(true);
  WiFi.mode(WIFI_STA);
  startStationConnect();
}

void onWiFiEvent(WiFiEvent_t event, WiFiEventInfo_t info) {
  switch (event) {
    case ARDUINO_EVENT_WIFI_STA_GOT_IP:
      staGotIpFlag = true;
      staDisconnectedFlag = false;
      break;
    case ARDUINO_EVENT_WIFI_STA_DISCONNECTED:
      staDisconnectedFlag = true;
      staGotIpFlag = false;
      break;
    case ARDUINO_EVENT_WIFI_AP_STADISCONNECTED:
      portENTER_CRITICAL(&authMux);
      if (recoveryActive && memcmp(recoveryMac, info.wifi_ap_stadisconnected.mac, 6) == 0) {
        recoveryActive = false;
      }
      portEXIT_CRITICAL(&authMux);
      break;
    default:
      break;
  }
}

void serviceFailoverAndWiFi(uint32_t now) {
  if (!failoverActive) {
    if (staGotIpFlag) {
      staGotIpFlag = false;
      staConnected = true;
      disconnectedSinceMs = now;
      lastHubContactMs = now;
    }
    if (staDisconnectedFlag) {
      staDisconnectedFlag = false;
      if (staConnected) {
        staConnected = false;
        disconnectedSinceMs = now;
      }
    }

    const bool linkUp = (WiFi.status() == WL_CONNECTED);
    if (linkUp) {
      if (!staConnected) {
        staConnected = true;
        disconnectedSinceMs = now;
        lastHubContactMs = now;
      }
      if (now - lastHubContactMs >= FAILOVER_DELAY_MS) {
        enterFailoverMode();
        return;
      }
    } else {
      if (staConnected) {
        staConnected = false;
        disconnectedSinceMs = now;
      }
      if (now - disconnectedSinceMs >= FAILOVER_DELAY_MS) {
        enterFailoverMode();
        return;
      }
      if (now - lastStaAttemptMs >= STA_RETRY_STEP_MS) {
        startStationConnect();
      }
    }
  } else {
    if (!hubScanRunning && (now - lastHubScanMs >= HUB_RESCAN_MS)) {
      const int16_t startResult = WiFi.scanNetworks(true, false, false, 120, HUB_WIFI_CHANNEL);
      if (startResult == WIFI_SCAN_RUNNING) {
        hubScanRunning = true;
      }
      lastHubScanMs = now;
    }
    if (hubScanRunning) {
      const int16_t found = WiFi.scanComplete();
      if (found >= 0) {
        hubScanRunning = false;
        uint8_t myApMac[6] = {};
        esp_wifi_get_mac(WIFI_IF_AP, myApMac);
        bool hubDetected = false;
        for (int16_t i = 0; i < found; ++i) {
          if (WiFi.SSID(i) == HUB_SSID) {
            const uint8_t* bssid = WiFi.BSSID(i);
            if (bssid != nullptr && memcmp(bssid, myApMac, 6) != 0) {
              hubDetected = true;
              break;
            }
          }
        }
        WiFi.scanDelete();
        if (hubDetected) {
          exitFailoverMode();
          return;
        }
      } else if (found == WIFI_SCAN_FAILED) {
        hubScanRunning = false;
        WiFi.scanDelete();
      }
    }
  }
}

// ========================================
// DS3231 RTC & AUTOMATIC MONTHLY BILLING RESET
// ========================================

const char* monthShortName(uint8_t month) {
  static const char* const MONTHS[12] = {
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
  };
  return (month >= 1 && month <= 12) ? MONTHS[month - 1] : "???";
}

bool probeRtcBusLocked() {
  Wire.beginTransmission(RTC_ADDRESS);
  return Wire.endTransmission() == 0;
}

void updateRtcSnapshotFromDateTime(const DateTime& dt, bool lostPower) {
  RtcSnapshot next{};
  const bool valid =
    dt.year() >= 2024 && dt.year() <= 2099 &&
    dt.month() >= 1 && dt.month() <= 12 &&
    dt.day() >= 1 && dt.day() <= 31 &&
    dt.hour() <= 23 && dt.minute() <= 59 && dt.second() <= 59;

  next.online = true;
  next.lostPower = lostPower;
  next.timeValid = valid;
  next.year = dt.year();
  next.month = dt.month();
  next.day = dt.day();
  next.hour = dt.hour();
  next.minute = dt.minute();
  next.second = dt.second();

  if (valid) {
    const uint8_t h12 = (dt.hour() % 12 == 0) ? 12 : (dt.hour() % 12);
    const char* ampm = dt.hour() >= 12 ? "PM" : "AM";
    snprintf(
      next.display, sizeof(next.display),
      "%s %u, %04u %02u:%02u:%02u %s",
      monthShortName(dt.month()),
      static_cast<unsigned>(dt.day()),
      static_cast<unsigned>(dt.year()),
      static_cast<unsigned>(h12),
      static_cast<unsigned>(dt.minute()),
      static_cast<unsigned>(dt.second()),
      ampm
    );
    snprintf(
      next.isoDate, sizeof(next.isoDate), "%04u-%02u-%02u",
      static_cast<unsigned>(dt.year()),
      static_cast<unsigned>(dt.month()),
      static_cast<unsigned>(dt.day())
    );
    snprintf(
      next.isoTime, sizeof(next.isoTime), "%02u:%02u:%02u",
      static_cast<unsigned>(dt.hour()),
      static_cast<unsigned>(dt.minute()),
      static_cast<unsigned>(dt.second())
    );
  } else {
    snprintf(next.display, sizeof(next.display), "RTC Unset - Sync Clock");
  }

  portENTER_CRITICAL(&meterMux);
  rtcSnapshot = next;
  portEXIT_CRITICAL(&meterMux);
}

void setRtcOfflineSnapshot() {
  RtcSnapshot offline{};
  snprintf(offline.display, sizeof(offline.display), "RTC Offline");
  portENTER_CRITICAL(&meterMux);
  rtcSnapshot = offline;
  portEXIT_CRITICAL(&meterMux);
}

void initRtc() {
  if (i2cMutex == nullptr) return;
  if (xSemaphoreTake(i2cMutex, pdMS_TO_TICKS(200)) != pdTRUE) return;

  Wire.setClock(LCD_I2C_CLOCK_HZ);
  Wire.setTimeOut(LCD_I2C_TIMEOUT_MS);

  if (probeRtcBusLocked() && rtc.begin(&Wire)) {
    rtcReady = true;
    const bool lost = rtc.lostPower();
    const DateTime dt = rtc.now();
    xSemaphoreGive(i2cMutex);
    updateRtcSnapshotFromDateTime(dt, lost);
  } else {
    rtcReady = false;
    xSemaphoreGive(i2cMutex);
    setRtcOfflineSnapshot();
  }
}

void loadBillingData() {
  if (!storageReady) return;

  if (preferences.getBytesLength(BILL_CFG_KEY) == sizeof(BillingConfig)) {
    BillingConfig saved{};
    if (preferences.getBytes(BILL_CFG_KEY, &saved, sizeof(saved)) == sizeof(saved) && saved.resetDay <= 28) {
      portENTER_CRITICAL(&meterMux);
      billingConfig = saved;
      portEXIT_CRITICAL(&meterMux);
    }
  }

  if (preferences.getBytesLength(PREV_BILL_KEY) == sizeof(BillHistory)) {
    BillHistory saved{};
    if (preferences.getBytes(PREV_BILL_KEY, &saved, sizeof(saved)) == sizeof(saved)) {
      saved.period[sizeof(saved.period) - 1] = '\0';
      portENTER_CRITICAL(&meterMux);
      prevMonthBill = saved;
      portEXIT_CRITICAL(&meterMux);
    }
  }
}

void performMonthlyBillingReset(const RtcSnapshot& snap, uint32_t currentYM, uint8_t resetDay) {
  Reading sample[2];
  Tariff savedTariff;

  portENTER_CRITICAL(&meterMux);
  sample[0] = readings[0];
  sample[1] = readings[1];
  savedTariff = tariff;
  portEXIT_CRITICAL(&meterMux);

  const double effectiveRate = static_cast<double>(savedTariff.rateUnits) / RATE_SCALE;
  const double fixedCharge = savedTariff.fixedCents / 100.0;

  const double kwh1 = sample[0].online ? static_cast<double>(sample[0].kWh) : 0.0;
  const double kwh2 = sample[1].online ? static_cast<double>(sample[1].kWh) : 0.0;
  const double cost1 = kwh1 * effectiveRate;
  const double cost2 = kwh2 * effectiveRate;
  const double totalKwh = kwh1 + kwh2;
  const double totalBill = totalKwh * effectiveRate + fixedCharge;

  uint8_t prevMonth = (snap.month == 1) ? 12 : (snap.month - 1);
  uint16_t prevYear = (snap.month == 1) ? (snap.year - 1) : snap.year;

  BillHistory history{};
  history.valid = true;
  if (prevYear == snap.year) {
    snprintf(
      history.period, sizeof(history.period),
      "%s %u - %s %u, %04u",
      monthShortName(prevMonth), static_cast<unsigned>(resetDay),
      monthShortName(snap.month), static_cast<unsigned>(snap.day),
      static_cast<unsigned>(snap.year)
    );
  } else {
    snprintf(
      history.period, sizeof(history.period),
      "%s %u, %04u - %s %u, %04u",
      monthShortName(prevMonth), static_cast<unsigned>(resetDay), static_cast<unsigned>(prevYear),
      monthShortName(snap.month), static_cast<unsigned>(snap.day), static_cast<unsigned>(snap.year)
    );
  }

  history.ch1Kwh = static_cast<float>(kwh1);
  history.ch1Cost = static_cast<float>(cost1);
  history.ch2Kwh = static_cast<float>(kwh2);
  history.ch2Cost = static_cast<float>(cost2);
  history.totalKwh = static_cast<float>(totalKwh);
  history.totalBill = static_cast<float>(totalBill);

  BillingConfig updatedCfg{};
  updatedCfg.resetDay = resetDay;
  updatedCfg.lastResetYM = currentYM;

  if (storageReady) {
    preferences.putBytes(PREV_BILL_KEY, &history, sizeof(history));
    preferences.putBytes(BILL_CFG_KEY, &updatedCfg, sizeof(updatedCfg));
  }

  portENTER_CRITICAL(&meterMux);
  prevMonthBill = history;
  billingConfig = updatedCfg;
  // Queue both PZEM-004T meters to reset energy to 0.000 kWh.
  resetRequests |= 0x03;
  resets[0] = ResetState::Pending;
  resets[1] = ResetState::Pending;
  portEXIT_CRITICAL(&meterMux);
}

void serviceRtcAndBilling(uint32_t now) {
  if (now - lastRtcPollMs < RTC_POLL_MS) return;
  lastRtcPollMs = now;

  if (i2cMutex == nullptr) return;
  if (xSemaphoreTake(i2cMutex, pdMS_TO_TICKS(100)) != pdTRUE) return;

  Wire.setClock(LCD_I2C_CLOCK_HZ);
  Wire.setTimeOut(LCD_I2C_TIMEOUT_MS);

  const bool present = probeRtcBusLocked();
  if (!present) {
    rtcReady = false;
    xSemaphoreGive(i2cMutex);
    setRtcOfflineSnapshot();
    return;
  }

  if (!rtcReady) {
    rtcReady = rtc.begin(&Wire);
  }

  if (!rtcReady) {
    xSemaphoreGive(i2cMutex);
    setRtcOfflineSnapshot();
    return;
  }

  const bool lost = rtc.lostPower();
  const DateTime dt = rtc.now();
  xSemaphoreGive(i2cMutex);

  updateRtcSnapshotFromDateTime(dt, lost);

  // Check Automated Monthly Billing Reset after initial PZEM sample is available.
  if (!initialMeterSampleDone || !meterWorkerReady) return;

  RtcSnapshot snap;
  BillingConfig cfg;
  portENTER_CRITICAL(&meterMux);
  snap = rtcSnapshot;
  cfg = billingConfig;
  portEXIT_CRITICAL(&meterMux);

  if (!snap.online || !snap.timeValid || snap.lostPower || cfg.resetDay == 0) {
    return;
  }

  const uint32_t currentYM = static_cast<uint32_t>(snap.year) * 100u + snap.month;
  if (cfg.lastResetYM == currentYM) return;

  const bool exactDayMatch = (snap.day == cfg.resetDay);
  const bool catchupAfterOutage =
    (cfg.lastResetYM != 0 && currentYM > cfg.lastResetYM && snap.day >= cfg.resetDay);

  if (exactDayMatch || catchupAfterOutage) {
    performMonthlyBillingReset(snap, currentYM, cfg.resetDay);
  }
}

// ========================================
// LCD RECOVERY SCHEDULING
// ========================================

void scheduleLcdRecovery() {
  if (!lcdReady) return;
  const uint32_t deadline = millis() + LCD_RECOVER_DELAY_MS;
  portENTER_CRITICAL(&lcdMux);
  lcdRecoverPending = true;
  lcdRecoverDeadline = deadline;
  portEXIT_CRITICAL(&lcdMux);
}

// ========================================
// RELAY CONTROL
// ========================================

void setOutlet(uint8_t index, bool on) {
  const gpio_num_t pin = RELAY_PINS[index];

  if (RELAY_ACTIVE_LOW) {
    if (on) {
      gpio_set_level(pin, RELAY_ON);
      gpio_set_direction(pin, GPIO_MODE_OUTPUT);
    } else {
      gpio_set_direction(pin, GPIO_MODE_INPUT);
    }
  } else {
    gpio_set_level(pin, on ? RELAY_ON : RELAY_OFF);
  }

  portENTER_CRITICAL(&meterMux);
  Protection& p = protection[index];
  if (outlets[index].on != on) {
    ++p.generation;
    p.wattCount = 0;
    p.ampCount = 0;
    if (on) p.trip = TripReason::None;
  }
  outlets[index].on = on;
  if (!on) {
    outlets[index].timerActive = false;
    p.wattCount = 0;
    p.ampCount = 0;
    if (p.pending != TripReason::None) {
      p.trip = p.pending;
      p.pending = TripReason::None;
    }
  }
  portEXIT_CRITICAL(&meterMux);

  scheduleLcdRecovery();
}

// ========================================
// AUTOMATIC OVERLOAD CUTOFF & AUTO-OFF TIMERS
// ========================================

void serviceOverloadTrips() {
  for (uint8_t index = 0; index < 2; ++index) {
    portENTER_CRITICAL(&meterMux);
    const bool pending = protection[index].pending != TripReason::None;
    portEXIT_CRITICAL(&meterMux);
    if (pending) setOutlet(index, false);
  }
}

void serviceTimers(uint32_t now) {
  for (uint8_t index = 0; index < 2; ++index) {
    const Outlet& outlet = outlets[index];
    if (outlet.timerActive && static_cast<int32_t>(now - outlet.deadline) >= 0) {
      setOutlet(index, false);
    }
  }
}

uint32_t secondsRemaining(const Outlet& outlet, uint32_t now) {
  if (!outlet.timerActive) return 0;
  const int32_t left = static_cast<int32_t>(outlet.deadline - now);
  return left > 0 ? (static_cast<uint32_t>(left) + 999u) / 1000u : 0u;
}

// ========================================
// PZEM METER READING & POWER MATH
// ========================================

Reading sampleMeter(PZEM004Tv30& meter) {
  Reading result;
  result.volts = meter.voltage();
  if (isnan(result.volts) || !isfinite(result.volts)) return Reading{};

  result.amps = meter.current();
  result.watts = meter.power();
  result.kWh = meter.energy();

  if (
    isnan(result.amps) || !isfinite(result.amps) ||
    isnan(result.watts) || !isfinite(result.watts) ||
    isnan(result.kWh) || !isfinite(result.kWh)
  ) {
    return Reading{};
  }

  const float rawPf = meter.pf();
  result.pf = (isnan(rawPf) || !isfinite(rawPf) || rawPf < 0.0f) ? 0.0f : (rawPf > 1.0f ? 1.0f : rawPf);

  const float rawFreq = meter.frequency();
  result.frequency = (isnan(rawFreq) || !isfinite(rawFreq) || rawFreq < 0.0f) ? 0.0f : rawFreq;

  result.online = true;
  return result;
}

double sanitizeChannelPf(const Reading& sample, bool outletOn) {
  if (!sample.online || !outletOn || isnan(sample.pf) || !isfinite(sample.pf) || sample.pf <= 0.0f) {
    return 0.0;
  }
  return sample.pf > 1.0f ? 1.0 : static_cast<double>(sample.pf);
}

double sanitizeChannelFreq(const Reading& sample) {
  if (!sample.online || isnan(sample.frequency) || !isfinite(sample.frequency) || sample.frequency <= 0.0f) {
    return 0.0;
  }
  return static_cast<double>(sample.frequency);
}

double computeChannelVa(const Reading& sample) {
  if (!sample.online) return 0.0;
  const double va = static_cast<double>(sample.volts) * static_cast<double>(sample.amps);
  return (isnan(va) || !isfinite(va) || va <= 0.0) ? 0.0 : va;
}

double computeOverallPf(const Reading sample[2]) {
  const double totalWatts =
    (sample[0].online ? static_cast<double>(sample[0].watts) : 0.0) +
    (sample[1].online ? static_cast<double>(sample[1].watts) : 0.0);
  const double apparentPower = computeChannelVa(sample[0]) + computeChannelVa(sample[1]);
  if (!isfinite(apparentPower) || apparentPower <= 1e-6 || !isfinite(totalWatts) || totalWatts <= 0.0) {
    return 0.0;
  }
  double overallPf = totalWatts / apparentPower;
  if (!isfinite(overallPf) || overallPf < 0.0) return 0.0;
  return overallPf > 1.0 ? 1.0 : overallPf;
}

double computeLineFrequency(const Reading sample[2]) {
  const double freq1 = sanitizeChannelFreq(sample[0]);
  if (freq1 > 0.0) return freq1;
  const double freq2 = sanitizeChannelFreq(sample[1]);
  return freq2 > 0.0 ? freq2 : 0.0;
}

const char* resetName(ResetState state) {
  switch (state) {
    case ResetState::Pending:      return "pending";
    case ResetState::Acknowledged: return "acknowledged";
    case ResetState::NearZero:     return "near-zero";
    case ResetState::Unconfirmed:  return "unconfirmed";
    default:                       return "idle";
  }
}

const char* tripName(TripReason reason) {
  switch (reason) {
    case TripReason::MaxWatts: return "Tripped: Max Watts exceeded";
    case TripReason::MaxAmps:  return "Tripped: Max Amps exceeded";
    case TripReason::Both:     return "Tripped: Max Watts and Amps exceeded";
    default:                   return "";
  }
}

const char* tripLcdName(TripReason reason) {
  switch (reason) {
    case TripReason::MaxWatts: return "Max Watts";
    case TripReason::MaxAmps:  return "Max Amps";
    case TripReason::Both:     return "Watts and Amps";
    default:                   return "";
  }
}

void evaluateProtection(Protection& p, const Reading& sample, bool on, uint32_t generation) {
  if (generation != p.generation || p.pending != TripReason::None) return;
  if (!on || !sample.online) {
    p.wattCount = 0;
    p.ampCount = 0;
    return;
  }
  const bool wattsHigh = p.limits.wattsTenths != 0 && roundf(sample.watts * 10.0f) > p.limits.wattsTenths;
  const bool ampsHigh = p.limits.ampsMilli != 0 && roundf(sample.amps * 1000.0f) > p.limits.ampsMilli;
  p.wattCount = wattsHigh ? p.wattCount + 1 : 0;
  p.ampCount = ampsHigh ? p.ampCount + 1 : 0;
  const bool wattsTrip = p.wattCount >= TRIP_SAMPLE_COUNT;
  const bool ampsTrip = p.ampCount >= TRIP_SAMPLE_COUNT;
  if (wattsTrip || ampsTrip) {
    p.pending = (wattsTrip && ampsTrip) ? TripReason::Both : (wattsTrip ? TripReason::MaxWatts : TripReason::MaxAmps);
  }
}

void meterTask(void*) {
  static PZEM004Tv30 pzem1(Serial0, BULB_PZEM_RX, BULB_PZEM_TX);
  static PZEM004Tv30 pzem2(Serial1, FAN_PZEM_RX, FAN_PZEM_TX);
  PZEM004Tv30* const meters[] = { &pzem1, &pzem2 };

  uint32_t lastSample = millis() - SAMPLE_MS;
  uint8_t verifyMask = 0;
  uint8_t acknowledgedMask = 0;

  for (;;) {
    const uint32_t now = millis();
    if (now - lastSample >= SAMPLE_MS) {
      for (uint8_t index = 0; index < 2; ++index) {
        portENTER_CRITICAL(&meterMux);
        const uint32_t generation = protection[index].generation;
        portEXIT_CRITICAL(&meterMux);

        const Reading next = sampleMeter(*meters[index]);

        portENTER_CRITICAL(&meterMux);
        readings[index] = next;
        evaluateProtection(protection[index], next, outlets[index].on, generation);

        const uint8_t bit = 1u << index;
        if (verifyMask & bit) {
          if (acknowledgedMask & bit) resets[index] = ResetState::Acknowledged;
          else if (next.online && next.kWh <= 0.001f) resets[index] = ResetState::NearZero;
          else resets[index] = ResetState::Unconfirmed;
        }
        portEXIT_CRITICAL(&meterMux);
      }

      initialMeterSampleDone = true;

      portENTER_CRITICAL(&meterMux);
      verifyMask = resetRequests;
      resetRequests = 0;
      portEXIT_CRITICAL(&meterMux);

      acknowledgedMask = 0;
      for (uint8_t index = 0; index < 2; ++index) {
        const uint8_t bit = 1u << index;
        if ((verifyMask & bit) && meters[index]->resetEnergy()) {
          acknowledgedMask |= bit;
        }
      }

      lastSample = millis();
    }
    vTaskDelay(1);
  }
}

// ========================================
// DUAL-MODE ACCESS CONTROL (HUB SECRET OR LOCAL AUTH)
// ========================================

void reply(int status, const char* message) {
  server.sendHeader("Cache-Control", "no-store");
  server.send(status, "application/json", String("{\"message\":\"") + message + "\"}");
}

bool allowCommandHeader() {
  if (server.header(COMMAND_HEADER) == "SmartEnergyMeter") return true;
  reply(403, "Open the local dashboard to send commands.");
  return false;
}

bool requireReadAccess() {
  if (!failoverActive) {
    if (server.header(HUB_SECRET_HEADER) == HUB_SECRET_VALUE) {
      lastHubContactMs = millis();
      return true;
    }
    reply(403, "Use the ESP32-S3 hub at 192.168.4.1.");
    return false;
  }
  return requireAuthorizedClient();
}

bool requireWriteAccess() {
  if (!requireReadAccess()) return false;
  return allowCommandHeader();
}

// ========================================
// PERSISTENT ONE-TIME AUTH (USED IN FAILOVER MODE)
// ========================================

bool getClientMac(uint8_t macOut[6]) {
  const IPAddress clientIp = server.client().remoteIP();
  if (clientIp[0] == 0 && clientIp[1] == 0 && clientIp[2] == 0 && clientIp[3] == 0) return false;

  ip4_addr_t targetIp;
  IP4_ADDR(&targetIp, clientIp[0], clientIp[1], clientIp[2], clientIp[3]);

  wifi_sta_list_t staList{};
  if (esp_wifi_ap_get_sta_list(&staList) != ESP_OK || staList.num <= 0) return false;

  constexpr size_t MAX_STAS = sizeof(staList.sta) / sizeof(staList.sta[0]);
  const size_t staCount = static_cast<size_t>(staList.num) < MAX_STAS ? static_cast<size_t>(staList.num) : MAX_STAS;

#if defined(ESP_IDF_VERSION) && ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
  esp_netif_t* apNetif = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
  if (apNetif != nullptr) {
    esp_netif_pair_mac_ip_t pairs[MAX_STAS]{};
    for (size_t i = 0; i < staCount; ++i) memcpy(pairs[i].mac, staList.sta[i].mac, 6);
    if (esp_netif_dhcps_get_clients_by_mac(apNetif, staCount, pairs) == ESP_OK) {
      for (size_t i = 0; i < staCount; ++i) {
        if (pairs[i].ip.addr == targetIp.addr) {
          memcpy(macOut, pairs[i].mac, 6);
          return true;
        }
      }
    }
  }
#endif

  uint8_t arpMac[6] = {};
  bool arpFound = false;
  LOCK_TCPIP_CORE();
  struct eth_addr* ethRet = nullptr;
  const ip4_addr_t* ipRet = nullptr;
  if (etharp_find_addr(nullptr, &targetIp, &ethRet, &ipRet) >= 0 && ethRet != nullptr) {
    memcpy(arpMac, ethRet->addr, 6);
    arpFound = true;
  }
  UNLOCK_TCPIP_CORE();

  if (arpFound) {
    for (size_t i = 0; i < staCount; ++i) {
      if (memcmp(staList.sta[i].mac, arpMac, 6) == 0) {
        memcpy(macOut, arpMac, 6);
        return true;
      }
    }
  }
  return false;
}

bool isMacAuthorized(const uint8_t mac[6]) {
  bool authorized = false;
  portENTER_CRITICAL(&authMux);
  for (uint8_t i = 0; i < authStore.count; ++i) {
    if (memcmp(authStore.macs[i], mac, 6) == 0) { authorized = true; break; }
  }
  portEXIT_CRITICAL(&authMux);
  return authorized;
}

bool isCurrentClientAuthorized() {
  uint8_t mac[6] = {};
  return getClientMac(mac) && isMacAuthorized(mac);
}

bool requireAuthorizedClient() {
  if (isCurrentClientAuthorized()) return true;
  reply(401, "Unauthorized device");
  return false;
}

bool authorizeMac(const uint8_t mac[6]) {
  if (isMacAuthorized(mac)) return true;
  if (!storageReady) return false;
  AuthStore updated{};
  portENTER_CRITICAL(&authMux);
  updated = authStore;
  portEXIT_CRITICAL(&authMux);

  if (updated.count < MAX_AUTH_DEVICES) {
    memcpy(updated.macs[updated.count++], mac, 6);
  } else {
    memmove(updated.macs[0], updated.macs[1], (MAX_AUTH_DEVICES - 1) * 6);
    memcpy(updated.macs[MAX_AUTH_DEVICES - 1], mac, 6);
  }
  if (preferences.putBytes(AUTH_MACS_KEY, &updated, sizeof(updated)) != sizeof(updated)) return false;

  portENTER_CRITICAL(&authMux);
  authStore = updated;
  portEXIT_CRITICAL(&authMux);
  return true;
}

bool removeAuthorizedMac(const uint8_t mac[6]) {
  if (!storageReady) return false;
  AuthStore updated{};
  portENTER_CRITICAL(&authMux);
  updated = authStore;
  portEXIT_CRITICAL(&authMux);

  bool found = false;
  for (uint8_t i = 0; i < updated.count; ++i) {
    if (memcmp(updated.macs[i], mac, 6) == 0) {
      for (uint8_t j = i; j + 1 < updated.count; ++j) memcpy(updated.macs[j], updated.macs[j + 1], 6);
      --updated.count;
      found = true;
      break;
    }
  }
  if (!found) return true;
  if (preferences.putBytes(AUTH_MACS_KEY, &updated, sizeof(updated)) != sizeof(updated)) return false;

  portENTER_CRITICAL(&authMux);
  authStore = updated;
  portEXIT_CRITICAL(&authMux);
  return true;
}

bool clearAllAuthorizedDevices() {
  if (!storageReady) return false;
  AuthStore empty{};
  if (preferences.putBytes(AUTH_MACS_KEY, &empty, sizeof(empty)) != sizeof(empty)) return false;
  portENTER_CRITICAL(&authMux);
  authStore = empty;
  portEXIT_CRITICAL(&authMux);
  return true;
}

void loadAuthStore() {
  if (!storageReady || preferences.getBytesLength(AUTH_MACS_KEY) != sizeof(AuthStore)) return;
  AuthStore saved{};
  if (preferences.getBytes(AUTH_MACS_KEY, &saved, sizeof(saved)) == sizeof(saved) && saved.count <= MAX_AUTH_DEVICES) {
    portENTER_CRITICAL(&authMux);
    authStore = saved;
    portEXIT_CRITICAL(&authMux);
  }
}

void grantRecovery(const uint8_t mac[6]) {
  const uint32_t expiry = millis() + RECOVERY_WINDOW_MS;
  portENTER_CRITICAL(&authMux);
  memcpy(recoveryMac, mac, 6);
  recoveryExpiry = expiry;
  recoveryActive = true;
  portEXIT_CRITICAL(&authMux);
}

void clearRecovery() {
  portENTER_CRITICAL(&authMux);
  recoveryActive = false;
  portEXIT_CRITICAL(&authMux);
}

bool isCurrentClientRecoveryVerified() {
  uint8_t mac[6] = {};
  if (!getClientMac(mac)) return false;
  const uint32_t now = millis();
  bool valid = false;
  portENTER_CRITICAL(&authMux);
  if (recoveryActive) {
    if (static_cast<int32_t>(now - recoveryExpiry) >= 0) recoveryActive = false;
    else if (memcmp(recoveryMac, mac, 6) == 0) valid = true;
  }
  portEXIT_CRITICAL(&authMux);
  return valid;
}

void loadPortalPassword() {
  strncpy(portalPassword.value, DEFAULT_PORTAL_PASSWORD, MAX_PASSWORD_LEN);
  portalPassword.value[MAX_PASSWORD_LEN] = '\0';
  if (!storageReady || preferences.getBytesLength(PORTAL_PASS_KEY) != sizeof(PasswordStore)) return;
  PasswordStore saved{};
  if (preferences.getBytes(PORTAL_PASS_KEY, &saved, sizeof(saved)) == sizeof(saved) && saved.value[MAX_PASSWORD_LEN] == '\0') {
    const size_t len = strlen(saved.value);
    if (len >= MIN_PASSWORD_LEN && len <= MAX_PASSWORD_LEN) {
      portENTER_CRITICAL(&authMux);
      portalPassword = saved;
      portEXIT_CRITICAL(&authMux);
    }
  }
}

bool savePortalPassword(const String& newPassword) {
  if (!storageReady) return false;
  PasswordStore updated{};
  strncpy(updated.value, newPassword.c_str(), MAX_PASSWORD_LEN);
  updated.value[MAX_PASSWORD_LEN] = '\0';
  if (preferences.putBytes(PORTAL_PASS_KEY, &updated, sizeof(updated)) != sizeof(updated)) return false;
  portENTER_CRITICAL(&authMux);
  portalPassword = updated;
  portEXIT_CRITICAL(&authMux);
  return true;
}

bool isValidNewPassword(const String& text) {
  const size_t len = text.length();
  if (len < MIN_PASSWORD_LEN || len > MAX_PASSWORD_LEN) return false;
  for (size_t i = 0; i < len; ++i) {
    const unsigned char c = static_cast<unsigned char>(text[i]);
    if (c < 33 || c > 126) return false;
  }
  return true;
}

void handleAuth() {
  if (!failoverActive) { reply(403, "Login is hosted on the ESP32-S3 hub (192.168.4.1)."); return; }
  const bool isAjax = server.header(COMMAND_HEADER) == "SmartEnergyMeter";
  const String submitted = server.arg("password");

  PasswordStore current{};
  portENTER_CRITICAL(&authMux);
  current = portalPassword;
  portEXIT_CRITICAL(&authMux);

  if (submitted != current.value) {
    if (isAjax) reply(401, "Incorrect password. Please try again.");
    else { server.sendHeader("Cache-Control", "no-store"); server.send(401, "text/plain", "Incorrect password."); }
    return;
  }

  uint8_t mac[6] = {};
  if (!getClientMac(mac)) {
    if (isAjax) reply(500, "Could not identify device. Reconnect to Wi-Fi and retry.");
    else { server.sendHeader("Cache-Control", "no-store"); server.send(500, "text/plain", "Could not identify device."); }
    return;
  }

  if (!storageReady || !authorizeMac(mac)) {
    if (isAjax) reply(500, "Could not save device authorization.");
    else { server.sendHeader("Cache-Control", "no-store"); server.send(500, "text/plain", "Could not save device authorization."); }
    return;
  }

  if (isAjax) reply(200, "Device authorized. Opening dashboard...");
  else { server.sendHeader("Location", String("http://") + WiFi.softAPIP().toString() + "/", true); server.send(302, "text/plain", ""); }
}

void handleRecover() {
  if (!failoverActive) { reply(403, "Recovery is hosted on the ESP32-S3 hub."); return; }
  const bool isAjax = server.header(COMMAND_HEADER) == "SmartEnergyMeter";
  if (server.arg("recoveryPassword") != RECOVERY_PASSWORD) {
    if (isAjax) reply(401, "Incorrect owner recovery password.");
    else { server.sendHeader("Cache-Control", "no-store"); server.send(401, "text/plain", "Incorrect owner recovery password."); }
    return;
  }
  uint8_t mac[6] = {};
  if (!getClientMac(mac)) {
    if (isAjax) reply(500, "Could not identify device. Reconnect to Wi-Fi and retry.");
    else { server.sendHeader("Cache-Control", "no-store"); server.send(500, "text/plain", "Could not identify device."); }
    return;
  }
  grantRecovery(mac);
  if (isAjax) reply(200, "Owner verified. Redirecting to password reset...");
  else { server.sendHeader("Location", String("http://") + WiFi.softAPIP().toString() + "/change-password", true); server.send(302, "text/plain", ""); }
}

void handleChangePassword() {
  if (!failoverActive) { reply(403, "Password change is hosted on the ESP32-S3 hub."); return; }
  if (!isCurrentClientRecoveryVerified()) { reply(403, "Owner verification required or expired."); return; }
  if (!allowCommandHeader()) return;

  const String newPassword = server.arg("newPassword");
  if (newPassword != server.arg("confirmPassword")) { reply(400, "Passwords do not match."); return; }
  if (!isValidNewPassword(newPassword)) { reply(400, "Password must be 4 to 32 characters with no spaces."); return; }
  if (!storageReady || !savePortalPassword(newPassword)) { reply(500, "Could not save the new password."); return; }

  clearRecovery();
  clearAllAuthorizedDevices();
  reply(200, "Password changed! Redirecting to login...");
}

void handleLogout() {
  if (!failoverActive) { reply(403, "Logout is hosted on the ESP32-S3 hub."); return; }
  if (!requireAuthorizedClient() || !allowCommandHeader()) return;
  uint8_t mac[6] = {};
  if (!getClientMac(mac) || !removeAuthorizedMac(mac)) { reply(500, "Could not log out device."); return; }
  reply(200, "Device logged out.");
}

void handleAuthClear() {
  if (!failoverActive) { reply(403, "Auth clear is hosted on the ESP32-S3 hub."); return; }
  if (!requireAuthorizedClient() || !allowCommandHeader()) return;
  if (server.arg("ownerPassword") != RECOVERY_PASSWORD) { reply(403, "Incorrect owner password."); return; }
  if (!clearAllAuthorizedDevices()) { reply(500, "Could not clear authorized devices."); return; }
  reply(200, "All authorized devices cleared.");
}

// ========================================
// ENERGY RESET & NUMBER PARSING
// ========================================

void requestReset(uint8_t mask) {
  if (!meterWorkerReady) { reply(503, "Meter worker unavailable."); return; }
  bool busy = false;
  portENTER_CRITICAL(&meterMux);
  for (uint8_t index = 0; index < 2; ++index) {
    if ((mask & (1u << index)) && resets[index] == ResetState::Pending) busy = true;
  }
  if (!busy) {
    resetRequests |= mask;
    for (uint8_t index = 0; index < 2; ++index) {
      if (mask & (1u << index)) resets[index] = ResetState::Pending;
    }
  }
  portEXIT_CRITICAL(&meterMux);

  if (busy) reply(409, "A reset is already in progress for a selected channel.");
  else reply(202, "Energy reset queued. Check the meter status for the result.");
}

bool parseUnsigned(const String& text, uint32_t limit, uint32_t& output) {
  if (!text.length()) return false;
  uint32_t value = 0;
  for (size_t index = 0; index < text.length(); ++index) {
    const char c = text[index];
    if (c < '0' || c > '9') return false;
    const uint32_t digit = c - '0';
    if (value > limit / 10 || (value == limit / 10 && digit > limit % 10)) return false;
    value = 10 * value + digit;
  }
  output = value;
  return true;
}

bool parseDecimalAmount(const String& text, size_t maxDecimals, uint32_t scale, uint32_t limit, uint32_t& units) {
  const int point = text.indexOf('.');
  const String whole = point < 0 ? text : text.substring(0, point);
  const String fraction = point < 0 ? "" : text.substring(point + 1);
  if (!whole.length() && !fraction.length()) return false;
  if (fraction.length() > maxDecimals) return false;

  uint32_t wholeUnits = 0, fractionalUnits = 0;
  if (whole.length() && !parseUnsigned(whole, limit / scale, wholeUnits)) return false;
  if (fraction.length() && !parseUnsigned(fraction, scale - 1, fractionalUnits)) return false;
  for (size_t i = fraction.length(); i < maxDecimals; ++i) fractionalUnits *= 10;

  const uint32_t combined = wholeUnits * scale + fractionalUnits;
  if (combined > limit) return false;
  units = combined;
  return true;
}

// ========================================
// RTC SYNC & BILLING SCHEDULE ENDPOINTS
// ========================================

void handleSyncTime() {
  if (!requireWriteAccess()) return;

  uint32_t yr = 0, mo = 0, dy = 0, hr = 0, mn = 0, sc = 0;
  if (
    !parseUnsigned(server.arg("year"), 2099, yr) || yr < 2024 ||
    !parseUnsigned(server.arg("month"), 12, mo) || mo < 1 ||
    !parseUnsigned(server.arg("day"), 31, dy) || dy < 1 ||
    !parseUnsigned(server.arg("hour"), 23, hr) ||
    !parseUnsigned(server.arg("minute"), 59, mn) ||
    !parseUnsigned(server.arg("second"), 59, sc)
  ) {
    reply(400, "Invalid date/time values from browser.");
    return;
  }

  if (i2cMutex == nullptr || xSemaphoreTake(i2cMutex, pdMS_TO_TICKS(300)) != pdTRUE) {
    reply(503, "I2C bus busy. Try syncing again.");
    return;
  }

  Wire.setClock(LCD_I2C_CLOCK_HZ);
  Wire.setTimeOut(LCD_I2C_TIMEOUT_MS);

  if (!probeRtcBusLocked()) {
    rtcReady = false;
    xSemaphoreGive(i2cMutex);
    setRtcOfflineSnapshot();
    reply(503, "DS3231 RTC not detected on GPIO 6/7.");
    return;
  }

  if (!rtcReady) rtcReady = rtc.begin(&Wire);
  if (!rtcReady) {
    xSemaphoreGive(i2cMutex);
    setRtcOfflineSnapshot();
    reply(503, "Could not initialize DS3231 RTC.");
    return;
  }

  const DateTime synced(yr, mo, dy, hr, mn, sc);
  rtc.adjust(synced);
  const DateTime verified = rtc.now();
  xSemaphoreGive(i2cMutex);

  updateRtcSnapshotFromDateTime(verified, false);
  reply(200, "DS3231 clock synced to phone time.");
}

void handleBillingConfig() {
  if (!requireWriteAccess()) return;

  uint32_t day = 0;
  if (!parseUnsigned(server.arg("resetDay"), 28, day)) {
    reply(400, "Enter a valid day from 1 to 28 (or 0 to disable).");
    return;
  }

  if (!storageReady) {
    reply(503, "Billing storage is unavailable.");
    return;
  }

  portENTER_CRITICAL(&meterMux);
  BillingConfig updated = billingConfig;
  portEXIT_CRITICAL(&meterMux);

  updated.resetDay = static_cast<uint8_t>(day);

  if (preferences.putBytes(BILL_CFG_KEY, &updated, sizeof(updated)) != sizeof(updated)) {
    reply(500, "Could not save billing reset day.");
    return;
  }

  portENTER_CRITICAL(&meterMux);
  billingConfig = updated;
  portEXIT_CRITICAL(&meterMux);

  reply(200, day == 0 ? "Monthly auto-reset disabled." : "Billing reset day saved.");
}

// ========================================
// NVS TARIFF & OVERLOAD LIMITS STORAGE
// ========================================

void loadTariff() {
  storageReady = preferences.begin("energy-meter", false);
  if (!storageReady || preferences.getBytesLength(TARIFF_KEY) != sizeof(Tariff)) return;
  Tariff saved{};
  if (
    preferences.getBytes(TARIFF_KEY, &saved, sizeof(saved)) == sizeof(saved) &&
    saved.rateUnits <= MAX_RATE_UNITS && saved.fixedCents <= MAX_FIXED_CENTS
  ) {
    tariff = saved;
  }
}

void handleTariff() {
  if (!requireWriteAccess()) return;

  Tariff updated{};
  if (
    !parseDecimalAmount(server.arg("rate"), 4, RATE_SCALE, MAX_RATE_UNITS, updated.rateUnits) ||
    !parseDecimalAmount(server.arg("fixed"), 2, 100, MAX_FIXED_CENTS, updated.fixedCents)
  ) {
    reply(400, "Enter valid non-negative amounts.");
    return;
  }
  if (!storageReady) { reply(503, "Tariff storage is unavailable."); return; }

  portENTER_CRITICAL(&meterMux);
  const Tariff previous = tariff;
  portEXIT_CRITICAL(&meterMux);

  if (updated.rateUnits != previous.rateUnits || updated.fixedCents != previous.fixedCents) {
    if (preferences.putBytes(TARIFF_KEY, &updated, sizeof(updated)) != sizeof(updated)) {
      reply(500, "Could not save the tariff.");
      return;
    }
    portENTER_CRITICAL(&meterMux);
    tariff = updated;
    portEXIT_CRITICAL(&meterMux);
  }
  reply(200, "Tariff saved.");
}

void loadLimits() {
  if (!storageReady) return;
  for (uint8_t index = 0; index < 2; ++index) {
    Limits saved{};
    if (
      preferences.getBytesLength(LIMIT_KEYS[index]) == sizeof(saved) &&
      preferences.getBytes(LIMIT_KEYS[index], &saved, sizeof(saved)) == sizeof(saved) &&
      saved.wattsTenths <= MAX_WATTS_TENTHS && saved.ampsMilli <= MAX_AMPS_MILLI
    ) {
      portENTER_CRITICAL(&meterMux);
      protection[index].limits = saved;
      portEXIT_CRITICAL(&meterMux);
    }
  }
}

void handleLimits() {
  if (!requireWriteAccess()) return;
  const String channel = server.arg("channel");
  if (channel != "1" && channel != "2") { reply(400, "Invalid channel."); return; }

  const uint8_t index = (channel == "1") ? 0 : 1;
  Limits updated{};
  if (
    !parseDecimalAmount(server.arg("maxWatts"), 1, 10, MAX_WATTS_TENTHS, updated.wattsTenths) ||
    !parseDecimalAmount(server.arg("maxAmps"), 3, 1000, MAX_AMPS_MILLI, updated.ampsMilli)
  ) {
    reply(400, "Enter valid non-negative limits: watts (1 decimal), amps (3 decimals).");
    return;
  }
  if (!storageReady) { reply(503, "Limit storage unavailable."); return; }

  portENTER_CRITICAL(&meterMux);
  const Limits previous = protection[index].limits;
  portEXIT_CRITICAL(&meterMux);

  if (updated.wattsTenths != previous.wattsTenths || updated.ampsMilli != previous.ampsMilli) {
    if (preferences.putBytes(LIMIT_KEYS[index], &updated, sizeof(updated)) != sizeof(updated)) {
      reply(500, "Could not save limits.");
      return;
    }
    portENTER_CRITICAL(&meterMux);
    Protection& p = protection[index];
    p.limits = updated;
    ++p.generation;
    p.wattCount = 0;
    p.ampCount = 0;
    portEXIT_CRITICAL(&meterMux);
  }
  serviceOverloadTrips();
  reply(200, "Limits saved.");
}

// ========================================
// NODE CONTROL & TELEMETRY ENDPOINTS (/status & /data)
// ========================================

void handleControl() {
  if (!requireWriteAccess()) return;
  serviceOverloadTrips();

  const String channel = server.arg("channel");
  if (channel != "1" && channel != "2") { reply(400, "Invalid channel."); return; }

  const uint8_t index = (channel == "1") ? 0 : 1;
  const String action = server.arg("action");

  if (action == "on") {
    setOutlet(index, true);
    reply(200, "Outlet ON.");
  } else if (action == "off") {
    setOutlet(index, false);
    reply(200, "Outlet OFF.");
  } else if (action == "timer") {
    uint32_t minutes = 0, seconds = 0;
    if (
      !parseUnsigned(server.arg("mins"), MAX_TIMER_MIN, minutes) ||
      !parseUnsigned(server.arg("secs"), 59, seconds) ||
      (minutes == 0 && seconds == 0)
    ) {
      reply(400, "Enter a timer greater than zero, up to 720 minutes and 59 seconds.");
      return;
    }
    const uint32_t duration = (minutes * 60 + seconds) * 1000u;
    setOutlet(index, true);
    outlets[index].deadline = millis() + duration;
    outlets[index].timerActive = true;
    reply(200, "Auto-OFF timer set.");
  } else if (action == "reset") {
    requestReset(1u << index);
  } else {
    reply(400, "Unknown action.");
  }
}

void handleData() {
  if (!requireReadAccess()) return;

  serviceOverloadTrips();
  const uint32_t now = millis();
  serviceTimers(now);

  Reading sample[2];
  ResetState reset[2];
  Limits limits[2];
  TripReason trip[2];
  Tariff savedTariff;
  RtcSnapshot rtcSnap;
  BillingConfig billCfg;
  BillHistory hist;

  portENTER_CRITICAL(&meterMux);
  for (uint8_t index = 0; index < 2; ++index) {
    sample[index] = readings[index];
    reset[index] = resets[index];
    limits[index] = protection[index].limits;
    trip[index] = protection[index].trip;
  }
  savedTariff = tariff;
  rtcSnap = rtcSnapshot;
  billCfg = billingConfig;
  hist = prevMonthBill;
  portEXIT_CRITICAL(&meterMux);

  const double effectiveRate = static_cast<double>(savedTariff.rateUnits) / RATE_SCALE;
  const double fixedCharge = savedTariff.fixedCents / 100.0;

  const double pf1 = sanitizeChannelPf(sample[0], outlets[0].on);
  const double freq1 = sanitizeChannelFreq(sample[0]);
  const double kwh1 = sample[0].online ? static_cast<double>(sample[0].kWh) : 0.0;
  const double cost1 = kwh1 * effectiveRate;
  const double va1 = computeChannelVa(sample[0]);

  const double pf2 = sanitizeChannelPf(sample[1], outlets[1].on);
  const double freq2 = sanitizeChannelFreq(sample[1]);
  const double kwh2 = sample[1].online ? static_cast<double>(sample[1].kWh) : 0.0;
  const double cost2 = kwh2 * effectiveRate;
  const double va2 = computeChannelVa(sample[1]);

  const double pfValues[2] = { pf1, pf2 };
  const double freqValues[2] = { freq1, freq2 };
  const double costValues[2] = { cost1, cost2 };
  const double vaValues[2] = { va1, va2 };

  const double totalAmps = static_cast<double>(sample[0].amps) + sample[1].amps;
  const double totalWatts = static_cast<double>(sample[0].watts) + sample[1].watts;
  const double totalEnergy = kwh1 + kwh2;
  const double totalVa = va1 + va2;
  const double overallPf = computeOverallPf(sample);
  const double lineFreq = computeLineFrequency(sample);
  const double bill = totalEnergy * effectiveRate + fixedCharge;

  String json = "{\"channels\":[";
  json.reserve(2304);

  for (uint8_t index = 0; index < 2; ++index) {
    char entry[512];
    snprintf(
      entry, sizeof(entry),
      "%s{\"on\":%s,\"remaining\":%lu,\"online\":%s,"
      "\"volts\":%.1f,\"amps\":%.3f,\"watts\":%.1f,"
      "\"kWh\":%.3f,\"pf\":%.2f,\"freq\":%.1f,"
      "\"cost\":%.2f,\"va\":%.1f,\"reset\":\"%s\","
      "\"maxWatts\":%.1f,\"maxAmps\":%.3f,\"trip\":\"%s\"}",
      index ? "," : "",
      outlets[index].on ? "true" : "false",
      static_cast<unsigned long>(secondsRemaining(outlets[index], now)),
      sample[index].online ? "true" : "false",
      sample[index].volts, sample[index].amps, sample[index].watts, sample[index].kWh,
      pfValues[index], freqValues[index], costValues[index], vaValues[index],
      resetName(reset[index]),
      limits[index].wattsTenths / 10.0, limits[index].ampsMilli / 1000.0,
      tripName(trip[index])
    );
    json += entry;
  }

  char totals[512];
  snprintf(
    totals, sizeof(totals),
    "],\"pf1\":%.2f,\"freq1\":%.1f,\"cost1\":%.2f,\"va1\":%.1f,"
    "\"pf2\":%.2f,\"freq2\":%.1f,\"cost2\":%.2f,\"va2\":%.1f,"
    "\"overall_pf\":%.2f,\"line_freq\":%.1f,\"total_va\":%.1f,"
    "\"total\":{\"amps\":%.3f,\"watts\":%.1f,\"kWh\":%.3f,\"bill\":%.2f,"
    "\"overall_pf\":%.2f,\"line_freq\":%.1f,\"va\":%.1f},"
    "\"tariff\":{\"rate\":%.4f,\"fixed\":%.2f},\"complete\":%s,",
    pf1, freq1, cost1, va1,
    pf2, freq2, cost2, va2,
    overallPf, lineFreq, totalVa,
    totalAmps, totalWatts, totalEnergy, bill,
    overallPf, lineFreq, totalVa,
    effectiveRate, fixedCharge,
    (sample[0].online && sample[1].online) ? "true" : "false"
  );
  json += totals;

  char rtcAndHistory[512];
  snprintf(
    rtcAndHistory, sizeof(rtcAndHistory),
    "\"rtc\":{\"online\":%s,\"lostPower\":%s,\"datetime\":\"%s\",\"date\":\"%s\",\"time\":\"%s\"},"
    "\"billing\":{\"resetDay\":%u,\"lastResetYM\":%lu},"
    "\"prevMonth\":{\"valid\":%s,\"period\":\"%s\",\"ch1Kwh\":%.3f,\"ch1Cost\":%.2f,"
    "\"ch2Kwh\":%.3f,\"ch2Cost\":%.2f,\"totalKwh\":%.3f,\"totalBill\":%.2f}}",
    rtcSnap.online ? "true" : "false",
    rtcSnap.lostPower ? "true" : "false",
    rtcSnap.display,
    rtcSnap.isoDate,
    rtcSnap.isoTime,
    static_cast<unsigned>(billCfg.resetDay),
    static_cast<unsigned long>(billCfg.lastResetYM),
    hist.valid ? "true" : "false",
    hist.period,
    hist.ch1Kwh,
    hist.ch1Cost,
    hist.ch2Kwh,
    hist.ch2Cost,
    hist.totalKwh,
    hist.totalBill
  );
  json += rtcAndHistory;

  server.sendHeader("Cache-Control", "no-store");
  server.send(200, "application/json", json);
}

// ========================================
// CAPTIVE PORTAL PAGES (ACTIVE IN FAILOVER MODE)
// ========================================

void sendLoginPage() {
  server.sendHeader("Cache-Control", "no-store");
  server.send_P(200, PSTR("text/html; charset=utf-8"), LOGIN_PAGE);
}

void sendForgotPage() {
  if (!failoverActive) { reply(403, "Use the ESP32-S3 hub at 192.168.4.1."); return; }
  server.sendHeader("Cache-Control", "no-store");
  server.send_P(200, PSTR("text/html; charset=utf-8"), FORGOT_PAGE);
}

void sendChangePasswordPage() {
  if (!failoverActive) { reply(403, "Use the ESP32-S3 hub at 192.168.4.1."); return; }
  if (!isCurrentClientRecoveryVerified()) {
    server.sendHeader("Location", String("http://") + WiFi.softAPIP().toString() + "/forgot", true);
    server.send(302, "text/plain", "");
    return;
  }
  server.sendHeader("Cache-Control", "no-store");
  server.send_P(200, PSTR("text/html; charset=utf-8"), CHANGE_PW_PAGE);
}

void sendDashboard() {
  server.sendHeader("Cache-Control", "no-store");
  server.send_P(200, PSTR("text/html; charset=utf-8"), DASHBOARD);
}

void handlePortalEntry() {
  if (!failoverActive) { reply(403, "Use the ESP32-S3 hub at 192.168.4.1."); return; }
  if (isCurrentClientAuthorized()) sendDashboard();
  else sendLoginPage();
}

void redirectToPortal() {
  if (!failoverActive) { reply(404, "Endpoint not found."); return; }
  server.sendHeader("Location", String("http://") + WiFi.softAPIP().toString() + "/", true);
  server.send(302, "text/plain", "");
}

// ========================================
// OPTIMIZED 16x2 I2C LCD FUNCTIONS (MUTEX-PROTECTED)
// ========================================

void printLcdLineLocked(uint8_t row, const char* text) {
  char line[17];
  snprintf(line, sizeof(line), "%-16.16s", text);
  if (strcmp(lastLcdLines[row], line) == 0) return;
  lcd.setCursor(0, row);
  lcd.print(line);
  memcpy(lastLcdLines[row], line, sizeof(line));
}

void reinitLcdLocked() {
  Wire.setClock(LCD_I2C_CLOCK_HZ);
  Wire.setTimeOut(LCD_I2C_TIMEOUT_MS);
  lcd.init();
  lcd.backlight();
  lastLcdLines[0][0] = '\0';
  lastLcdLines[1][0] = '\0';
}

void drawLcdChannelLocked() {
  Reading sample[2];
  bool outletOn[2];
  TripReason trip[2];
  Tariff savedTariff;

  portENTER_CRITICAL(&meterMux);
  sample[0] = readings[0];
  sample[1] = readings[1];
  outletOn[0] = outlets[0].on;
  outletOn[1] = outlets[1].on;
  trip[0] = protection[0].trip;
  trip[1] = protection[1].trip;
  savedTariff = tariff;
  portEXIT_CRITICAL(&meterMux);

  if (trip[0] != TripReason::None && trip[1] != TripReason::None) {
    printLcdLineLocked(0, "CH1 OVERLOAD OFF");
    printLcdLineLocked(1, "CH2 OVERLOAD OFF");
    return;
  }

  if (trip[0] != TripReason::None || trip[1] != TripReason::None) {
    const uint8_t index = (trip[0] != TripReason::None) ? 0 : 1;
    printLcdLineLocked(0, index == 0 ? "CH1 OVERLOAD OFF" : "CH2 OVERLOAD OFF");
    printLcdLineLocked(1, tripLcdName(trip[index]));
    return;
  }

  char top[32], bottom[32];
  const uint8_t screen = LCD_SUMMARY_ONLY ? static_cast<uint8_t>(lcdChannel + 2) : lcdChannel;

  if (screen < 2) {
    const Reading& current = sample[screen];
    if (current.online) {
      snprintf(top, sizeof(top), "%u %.1fV %.2fA", static_cast<unsigned>(screen + 1), current.volts, current.amps);
      if (snprintf(bottom, sizeof(bottom), "%.1fW %.3fkWh", current.watts, current.kWh) > 16) {
        snprintf(bottom, sizeof(bottom), "%.0fW %.1fkWh", current.watts, current.kWh);
      }
    } else {
      snprintf(top, sizeof(top), "Channel %u", static_cast<unsigned>(screen + 1));
      snprintf(bottom, sizeof(bottom), "Meter offline");
    }
  } else if (screen == 2) {
    const double totalAmps = static_cast<double>(sample[0].amps) + sample[1].amps;
    const double totalWatts = static_cast<double>(sample[0].watts) + sample[1].watts;
    const double totalEnergy = static_cast<double>(sample[0].kWh) + sample[1].kWh;
    const double effectiveRate = static_cast<double>(savedTariff.rateUnits) / RATE_SCALE;
    const double fixedCharge = savedTariff.fixedCents / 100.0;
    const double bill = totalEnergy * effectiveRate + fixedCharge;

    if (snprintf(top, sizeof(top), "T:%.2fA %.1fW", totalAmps, totalWatts) > 16) {
      snprintf(top, sizeof(top), "T:%.1fA %.0fW", totalAmps, totalWatts);
    }
    if (snprintf(bottom, sizeof(bottom), "%.3fkWh P%.2f", totalEnergy, bill) > 16) {
      if (snprintf(bottom, sizeof(bottom), "%.2fkWh P%.2f", totalEnergy, bill) > 16) {
        snprintf(bottom, sizeof(bottom), "%.1fkWh P%.0f", totalEnergy, bill);
      }
    }
  } else if (screen == 3) {
    const double pf1 = sanitizeChannelPf(sample[0], outletOn[0]);
    const double pf2 = sanitizeChannelPf(sample[1], outletOn[1]);
    const double overallPf = computeOverallPf(sample);
    const double lineFreq = computeLineFrequency(sample);
    snprintf(top, sizeof(top), "P1:%.2f  P2:%.2f", pf1, pf2);
    snprintf(bottom, sizeof(bottom), "SYS PF:%.2f %2.0fHz", overallPf, lineFreq);
  } else {
    const double va1 = computeChannelVa(sample[0]);
    const double va2 = computeChannelVa(sample[1]);
    const double totalVa = va1 + va2;
    if (snprintf(top, sizeof(top), "VA1:%.1f VA2:%.1f", va1, va2) > 16) {
      if (snprintf(top, sizeof(top), "VA1:%.0f VA2:%.0f", va1, va2) > 16) {
        snprintf(top, sizeof(top), "1:%.0f 2:%.0fVA", va1, va2);
      }
    }
    if (snprintf(bottom, sizeof(bottom), "TOT VA: %.1f VA", totalVa) > 16) {
      if (snprintf(bottom, sizeof(bottom), "TOT VA:%.1fVA", totalVa) > 16) {
        snprintf(bottom, sizeof(bottom), "TOT VA:%.0f VA", totalVa);
      }
    }
  }

  printLcdLineLocked(0, top);
  printLcdLineLocked(1, bottom);
}

void initLcd() {
  if (i2cMutex == nullptr) return;
  if (xSemaphoreTake(i2cMutex, pdMS_TO_TICKS(200)) != pdTRUE) return;

  Wire.setClock(LCD_I2C_CLOCK_HZ);
  Wire.setTimeOut(LCD_I2C_TIMEOUT_MS);
  Wire.beginTransmission(LCD_ADDRESS);
  if (Wire.endTransmission() != 0) {
    xSemaphoreGive(i2cMutex);
    return;
  }

  reinitLcdLocked();
  printLcdLineLocked(0, "SmartEnergyNode");
  printLcdLineLocked(1, "RTC + Failover5s");
  lastLcdSwitch = lastLcdSample = millis();
  lcdReady = true;

  xSemaphoreGive(i2cMutex);
}

void refreshLcd(uint32_t now) {
  if (!lcdReady || i2cMutex == nullptr) return;

  portENTER_CRITICAL(&lcdMux);
  const bool recoverNow = lcdRecoverPending && static_cast<int32_t>(now - lcdRecoverDeadline) >= 0;
  if (recoverNow) lcdRecoverPending = false;
  portEXIT_CRITICAL(&lcdMux);

  const bool sampleDue = now - lastLcdSample >= SAMPLE_MS;
  if (!recoverNow && !sampleDue) return;

  const uint32_t periods = (now - lastLcdSwitch) / LCD_CHANNEL_MS;
  const bool rotated = periods > 0;
  if (rotated) {
    lcdChannel = (lcdChannel + periods) % LCD_SCREEN_COUNT;
    lastLcdSwitch += periods * LCD_CHANNEL_MS;
  }

  if (xSemaphoreTake(i2cMutex, pdMS_TO_TICKS(150)) == pdTRUE) {
    if (recoverNow || rotated) reinitLcdLocked();
    drawLcdChannelLocked();
    xSemaphoreGive(i2cMutex);
    lastLcdSample = now;
  }
}

void lcdTask(void*) {
  for (;;) {
    refreshLcd(millis());
    vTaskDelay(pdMS_TO_TICKS(10));
  }
}

// ========================================
// PHYSICAL MANUAL OVERRIDE (ANTI-RESTART)
// ========================================

void setupPhysicalSwitches() {
  for (uint8_t channel = 0; channel < 2; ++channel) pinMode(physicalSwitches[channel].pin, INPUT_PULLUP);
  delay(5);
  for (uint8_t channel = 0; channel < 2; ++channel) {
    auto& input = physicalSwitches[channel];
    input.lastReading = digitalRead(input.pin);
    input.stableReading = input.lastReading;
  }
}

void servicePhysicalSwitches() {
  const uint32_t now = millis();
  for (uint8_t channel = 0; channel < 2; ++channel) {
    auto& input = physicalSwitches[channel];
    const int reading = digitalRead(input.pin);
    if (reading != input.lastReading) {
      input.lastReading = reading;
      input.changedAt = now;
    }
    if (reading != input.stableReading && now - input.changedAt >= PHYSICAL_SWITCH_DEBOUNCE_MS) {
      input.stableReading = reading;
      setOutlet(channel, input.stableReading == LOW);
    }
  }
}

// ========================================
// ESP32-C6-N4 NODE SETUP
// ========================================

void setup() {
  gpio_config_t relayOutputs{};
  relayOutputs.mode = RELAY_ACTIVE_LOW ? GPIO_MODE_INPUT : GPIO_MODE_OUTPUT;
  for (gpio_num_t pin : RELAY_PINS) {
    gpio_set_level(pin, RELAY_OFF);
    relayOutputs.pin_bit_mask |= 1ULL << pin;
  }
  gpio_config(&relayOutputs);

  setupPhysicalSwitches();

#if defined(ARDUINO_USB_CDC_ON_BOOT) && ARDUINO_USB_CDC_ON_BOOT
  Serial.begin(115200);
#endif

  loadTariff();
  loadLimits();
  loadBillingData();
  loadPortalPassword();
  loadAuthStore();

  // Initialize shared I2C bus (GPIO 6 SDA, GPIO 7 SCL) for both 16x2 LCD and MINI DS3231 RTC.
  i2cMutex = xSemaphoreCreateMutex();
  Wire.begin(LCD_SDA, LCD_SCL);
  Wire.setClock(LCD_I2C_CLOCK_HZ);
  Wire.setTimeOut(LCD_I2C_TIMEOUT_MS);

  initLcd();
  initRtc();

  if (lcdReady && xTaskCreate(lcdTask, "lcd-io", 4096, nullptr, tskIDLE_PRIORITY, nullptr) != pdPASS) {
    lcdReady = false;
  }

  meterWorkerReady = xTaskCreate(meterTask, "pzem-io", 4096, nullptr, tskIDLE_PRIORITY, nullptr) == pdPASS;

  WiFi.onEvent(onWiFiEvent);
  WiFi.mode(WIFI_STA);
  WiFi.persistent(false);
  WiFi.setAutoReconnect(false);

  const uint32_t now = millis();
  disconnectedSinceMs = now;
  lastHubContactMs = now;
  startStationConnect();

  server.collectHeaders(nodeHeaders, 2);

  server.on("/", HTTP_GET, handlePortalEntry);
  server.on("/forgot", HTTP_GET, sendForgotPage);
  server.on("/change-password", HTTP_GET, sendChangePasswordPage);
  server.on("/auth", HTTP_POST, handleAuth);
  server.on("/recover", HTTP_POST, handleRecover);
  server.on("/change-password", HTTP_POST, handleChangePassword);
  server.on("/logout", HTTP_POST, handleLogout);
  server.on("/auth-clear", HTTP_POST, handleAuthClear);

  server.on("/ping", HTTP_GET, []() {
    if (!requireReadAccess()) return;
    reply(200, "ESP32-C6 Node Online");
  });

  // Expose full telemetry + RTC + Previous Month History on both /status and /data
  server.on("/status", HTTP_GET, handleData);
  server.on("/data", HTTP_GET, handleData);

  server.on("/control", HTTP_POST, handleControl);
  server.on("/tariff", HTTP_POST, handleTariff);
  server.on("/limits", HTTP_POST, handleLimits);
  server.on("/sync-time", HTTP_POST, handleSyncTime);
  server.on("/billing", HTTP_POST, handleBillingConfig);

  server.on("/reset-all", HTTP_POST, []() {
    if (requireWriteAccess()) requestReset(0x03);
  });

  server.on("/all-off", HTTP_POST, []() {
    if (!requireWriteAccess()) return;
    setOutlet(0, false);
    setOutlet(1, false);
    reply(200, "Both outlets OFF. Timers canceled.");
  });

  server.on("/generate_204", HTTP_GET, redirectToPortal);
  server.on("/gen_204", HTTP_GET, redirectToPortal);
  server.on("/hotspot-detect.html", HTTP_GET, redirectToPortal);
  server.on("/ncsi.txt", HTTP_GET, redirectToPortal);
  server.on("/connecttest.txt", HTTP_GET, redirectToPortal);
  server.on("/redirect", HTTP_GET, redirectToPortal);

  server.onNotFound([]() {
    if (failoverActive && server.method() == HTTP_GET) {
      redirectToPortal();
      return;
    }
    reply(404, "Endpoint not found.");
  });

  server.begin();
}

// ========================================
// FAST MAIN LOOP
// ========================================

void loop() {
  const uint32_t now = millis();

  serviceOverloadTrips();
  servicePhysicalSwitches();
  serviceTimers(now);
  serviceRtcAndBilling(now);
  serviceFailoverAndWiFi(now);

  if (failoverActive) {
    dnsServer.processNextRequest();
  }

  server.handleClient();
  serviceOverloadTrips();

  delay(1);
}
