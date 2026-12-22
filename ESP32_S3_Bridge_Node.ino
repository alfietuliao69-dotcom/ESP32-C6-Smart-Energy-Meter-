#include <Arduino.h>
#include <WiFi.h>
#include <DNSServer.h>
#include <WebServer.h>
#include <HTTPClient.h>
#include <Preferences.h>
#include <esp_idf_version.h>
#include <esp_wifi.h>
#include <esp_netif.h>
#include <lwip/etharp.h>
#include <lwip/ip4_addr.h>
#include <lwip/tcpip.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/semphr.h>
#include <string.h>

// ========================================
// NETWORK & SECURITY CONFIGURATION
// ========================================

constexpr char AP_NAME[] = "SmartEnergyMeter";
constexpr char AP_PASSWORD[] = ""; // Must match HUB_PASSWORD on ESP32-C6
constexpr uint8_t DNS_PORT = 53;

const IPAddress AP_LOCAL_IP(192, 168, 4, 1);
const IPAddress AP_GATEWAY(192, 168, 4, 1);
const IPAddress AP_SUBNET(255, 255, 255, 0);

constexpr char NODE_IP_STR[] = "192.168.4.50";
constexpr char NODE_BASE_URL[] = "http://192.168.4.50";

constexpr char HUB_SECRET_HEADER[] = "X-Hub-Secret";
constexpr char HUB_SECRET_VALUE[] = "SmartEnergyMeter-Node-Key";

constexpr uint32_t NODE_POLL_MS = 1000;
constexpr uint16_t NODE_HTTP_TIMEOUT_MS = 1500;

constexpr char DEFAULT_PORTAL_PASSWORD[] = "Alfie18650";
constexpr char RECOVERY_PASSWORD[] = "Alfie21700";

constexpr size_t MIN_PASSWORD_LEN = 4;
constexpr size_t MAX_PASSWORD_LEN = 32;
constexpr size_t MAX_AUTH_DEVICES = 10;
constexpr uint32_t RECOVERY_WINDOW_MS = 180000; // 3 minutes

constexpr char PORTAL_PASS_KEY[] = "portal_pw";
constexpr char AUTH_MACS_KEY[] = "auth_macs_v2";

constexpr char COMMAND_HEADER[] = "X-Requested-With";
const char* commandHeaders[] = { COMMAND_HEADER };

const char FALLBACK_NODE_JSON[] =
  "{\"channels\":["
    "{\"on\":false,\"remaining\":0,\"online\":false,\"volts\":0.0,\"amps\":0.000,"
    "\"watts\":0.0,\"kWh\":0.000,\"pf\":0.00,\"freq\":0.0,\"cost\":0.00,\"va\":0.0,"
    "\"reset\":\"idle\",\"maxWatts\":0.0,\"maxAmps\":0.000,\"trip\":\"\"},"
    "{\"on\":false,\"remaining\":0,\"online\":false,\"volts\":0.0,\"amps\":0.000,"
    "\"watts\":0.0,\"kWh\":0.000,\"pf\":0.00,\"freq\":0.0,\"cost\":0.00,\"va\":0.0,"
    "\"reset\":\"idle\",\"maxWatts\":0.0,\"maxAmps\":0.000,\"trip\":\"\"}"
  "],"
  "\"pf1\":0.00,\"freq1\":0.0,\"cost1\":0.00,\"va1\":0.0,"
  "\"pf2\":0.00,\"freq2\":0.0,\"cost2\":0.00,\"va2\":0.0,"
  "\"overall_pf\":0.00,\"line_freq\":0.0,\"total_va\":0.0,"
  "\"total\":{\"amps\":0.000,\"watts\":0.0,\"kWh\":0.000,\"bill\":0.00,"
  "\"overall_pf\":0.00,\"line_freq\":0.0,\"va\":0.0},"
  "\"tariff\":{\"rate\":12.9579,\"fixed\":5.00},\"complete\":false,"
  "\"rtc\":{\"online\":false,\"lostPower\":false,\"datetime\":\"Waiting for ESP32-C6...\",\"date\":\"\",\"time\":\"\"},"
  "\"billing\":{\"resetDay\":19,\"lastResetYM\":0},"
  "\"prevMonth\":{\"valid\":false,\"period\":\"\",\"ch1Kwh\":0.000,\"ch1Cost\":0.00,"
  "\"ch2Kwh\":0.000,\"ch2Cost\":0.00,\"totalKwh\":0.000,\"totalBill\":0.00}}";

// ========================================
// DATA STRUCTURES
// ========================================

struct PasswordStore {
  char value[MAX_PASSWORD_LEN + 1] = {};
};

struct AuthStore {
  uint8_t count = 0;
  uint8_t macs[MAX_AUTH_DEVICES][6] = {};
};

// ========================================
// GLOBAL VARIABLES
// ========================================

PasswordStore portalPassword{};
AuthStore authStore{};
bool recoveryActive = false;
uint8_t recoveryMac[6] = {};
uint32_t recoveryExpiry = 0;
portMUX_TYPE authMux = portMUX_INITIALIZER_UNLOCKED;

Preferences preferences;
bool storageReady = false;

DNSServer dnsServer;
WebServer server(80);

SemaphoreHandle_t nodeHttpMutex = nullptr;
SemaphoreHandle_t nodeCacheMutex = nullptr;

String cachedNodeJson = FALLBACK_NODE_JSON;
bool nodeOnline = false;
volatile bool forceNodePoll = false;

// ========================================
// CAPTIVE PORTAL LOGIN PAGE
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
    <p class="subtitle">Enter the portal password once to authorize this device.</p>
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
    <small class="note">One-time verification: once authorized, reconnecting to Wi-Fi opens the dashboard automatically.</small>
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
// COMPLETE CENTRAL WEB DASHBOARD (ESP32-S3)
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
#connection.ok{background:#164434;color:#b0f5cf}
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
    <span class="rtc-label">DS3231 Real-Time Clock (Synced from ESP32-C6)</span>
    <span id="rtc-clock">Waiting for ESP32-C6...</span>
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
    <small class="meter">Waiting for ESP32-C6 node...</small>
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
  const nodeOk = Boolean(data.nodeOnline);

  conn.textContent = nodeOk ?
    'Node Online (' + (data.nodeIp || '192.168.4.50') + ')' :
    'Node Offline (' + (data.nodeIp || '192.168.4.50') + ')';
  conn.classList.toggle('ok', nodeOk);
  conn.classList.toggle('warn', !nodeOk);

  const rtcEl = $('rtc-clock');
  if (!nodeOk) {
    rtcEl.textContent = 'Node Offline - Clock Stale';
    rtcEl.classList.add('warn');
  } else if (data.rtc && data.rtc.online) {
    rtcEl.textContent = data.rtc.lostPower ? (data.rtc.datetime + ' (Sync Needed)') : data.rtc.datetime;
    rtcEl.classList.toggle('warn', Boolean(data.rtc.lostPower));
  } else {
    rtcEl.textContent = 'RTC Offline (Check DS3231 on C6 GPIO 6/7)';
    rtcEl.classList.add('warn');
  }

  data.channels.forEach((channel, index) => {
    const card = cards[index];
    const state = card.querySelector('.state');
    state.textContent = channel.on ? 'ON' : 'OFF';
    state.classList.toggle('on', channel.on);

    card.querySelector('.meter').textContent = !nodeOk ?
      'ESP32-C6 node offline - readings may be stale' :
      (channel.online ? 'Meter online' : 'Meter unavailable') + (resetText[channel.reset] || '');

    const warning = card.querySelector('.trip-warning');
    const unavailable = nodeOk && !channel.online && (channel.maxWatts > 0 || channel.maxAmps > 0);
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

  $('bill-note').textContent = !nodeOk ?
    'Waiting for ESP32-C6 node (192.168.4.50) to reconnect...' :
    (data.complete ?
      'Estimate uses the displayed kWh and saved rates.' :
      'Partial estimate - one or both meters are unavailable.');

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
  const deadline = setTimeout(() => controller.abort(), 4000);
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
      conn.textContent = 'Hub Disconnected';
      conn.classList.remove('ok');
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
// SERVER RESPONSE HELPERS
// ========================================

void reply(int status, const char* message) {
  server.sendHeader("Cache-Control", "no-store");
  server.send(status, "application/json", String("{\"message\":\"") + message + "\"}");
}

bool allowCommand() {
  if (server.header(COMMAND_HEADER) == "SmartEnergyMeter") return true;
  reply(403, "Open the local dashboard to send commands.");
  return false;
}

String urlEncode(const String& value) {
  String encoded;
  encoded.reserve(value.length() * 3);
  const char hex[] = "0123456789ABCDEF";
  for (size_t i = 0; i < value.length(); ++i) {
    const unsigned char c = static_cast<unsigned char>(value[i]);
    if (
      (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
      (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~'
    ) {
      encoded += static_cast<char>(c);
    } else {
      encoded += '%';
      encoded += hex[(c >> 4) & 0x0F];
      encoded += hex[c & 0x0F];
    }
  }
  return encoded;
}

String buildForwardedFormBody() {
  String body;
  const int count = server.args();
  for (int i = 0; i < count; ++i) {
    if (server.argName(i) == "plain") continue;
    if (body.length() > 0) body += '&';
    body += urlEncode(server.argName(i));
    body += '=';
    body += urlEncode(server.arg(i));
  }
  return body;
}

// ========================================
// HUB-TO-NODE HTTP CLIENT (ESP32-S3 -> ESP32-C6)
// ========================================

bool fetchNodeTelemetryLocked() {
  WiFiClient client;
  HTTPClient http;

  http.setReuse(false);
  http.setConnectTimeout(NODE_HTTP_TIMEOUT_MS);
  http.setTimeout(NODE_HTTP_TIMEOUT_MS);

  const String url = String(NODE_BASE_URL) + "/status";
  if (!http.begin(client, url)) return false;

  http.addHeader(HUB_SECRET_HEADER, HUB_SECRET_VALUE);
  const int httpCode = http.GET();

  bool success = false;
  String payload;
  if (httpCode == 200) {
    payload = http.getString();
    if (payload.length() > 2 && payload[0] == '{') success = true;
  }
  http.end();

  if (xSemaphoreTake(nodeCacheMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
    if (success) {
      cachedNodeJson = payload;
      nodeOnline = true;
    } else {
      nodeOnline = false;
    }
    xSemaphoreGive(nodeCacheMutex);
  }
  return success;
}

void nodePollTask(void*) {
  uint32_t lastPoll = 0;
  for (;;) {
    const uint32_t now = millis();
    if ((now - lastPoll >= NODE_POLL_MS) || forceNodePoll) {
      forceNodePoll = false;
      if (xSemaphoreTake(nodeHttpMutex, pdMS_TO_TICKS(500)) == pdTRUE) {
        fetchNodeTelemetryLocked();
        xSemaphoreGive(nodeHttpMutex);
      }
      lastPoll = millis();
    }
    vTaskDelay(pdMS_TO_TICKS(25));
  }
}

void forwardPostToNode(const char* path) {
  if (!requireAuthorizedClient()) return;
  if (!allowCommand()) return;

  const String formBody = buildForwardedFormBody();

  if (xSemaphoreTake(nodeHttpMutex, pdMS_TO_TICKS(2500)) != pdTRUE) {
    reply(503, "Node communication busy. Please try again.");
    return;
  }

  WiFiClient client;
  HTTPClient http;
  http.setReuse(false);
  http.setConnectTimeout(NODE_HTTP_TIMEOUT_MS);
  http.setTimeout(NODE_HTTP_TIMEOUT_MS);

  const String url = String(NODE_BASE_URL) + path;
  int httpCode = -1;
  String responseBody;

  if (http.begin(client, url)) {
    http.addHeader("Content-Type", "application/x-www-form-urlencoded");
    http.addHeader(COMMAND_HEADER, "SmartEnergyMeter");
    http.addHeader(HUB_SECRET_HEADER, HUB_SECRET_VALUE);
    httpCode = http.POST(formBody);
    if (httpCode > 0) responseBody = http.getString();
    http.end();
  }

  if (httpCode > 0) {
    fetchNodeTelemetryLocked();
    xSemaphoreGive(nodeHttpMutex);
    server.sendHeader("Cache-Control", "no-store");
    if (responseBody.length() > 0 && responseBody[0] == '{') {
      server.send(httpCode, "application/json", responseBody);
    } else {
      reply(httpCode, "Command processed.");
    }
  } else {
    xSemaphoreGive(nodeHttpMutex);
    if (xSemaphoreTake(nodeCacheMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
      nodeOnline = false;
      xSemaphoreGive(nodeCacheMutex);
    }
    reply(503, "ESP32-C6 relay node (192.168.4.50) is offline.");
  }
}

void handleHubData() {
  if (!requireAuthorizedClient()) return;

  String snapshot;
  bool online = false;

  if (xSemaphoreTake(nodeCacheMutex, pdMS_TO_TICKS(200)) == pdTRUE) {
    snapshot = cachedNodeJson;
    online = nodeOnline;
    xSemaphoreGive(nodeCacheMutex);
  } else {
    snapshot = FALLBACK_NODE_JSON;
    online = false;
  }

  String json;
  json.reserve(snapshot.length() + 64);
  json = "{\"nodeOnline\":";
  json += online ? "true" : "false";
  json += ",\"nodeIp\":\"";
  json += NODE_IP_STR;
  json += "\",";
  json += snapshot.substring(1);

  server.sendHeader("Cache-Control", "no-store");
  server.send(200, "application/json", json);
}

// ========================================
// PERSISTENT ONE-TIME AUTH & PASSWORD RECOVERY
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

void onWiFiEvent(WiFiEvent_t event, WiFiEventInfo_t info) {
  if (event == ARDUINO_EVENT_WIFI_AP_STADISCONNECTED) {
    portENTER_CRITICAL(&authMux);
    if (recoveryActive && memcmp(recoveryMac, info.wifi_ap_stadisconnected.mac, 6) == 0) {
      recoveryActive = false;
    }
    portEXIT_CRITICAL(&authMux);
  } else if (event == ARDUINO_EVENT_WIFI_AP_STACONNECTED) {
    forceNodePoll = true;
  }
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
  if (!isCurrentClientRecoveryVerified()) { reply(403, "Owner verification required or expired."); return; }
  if (!allowCommand()) return;

  const String newPassword = server.arg("newPassword");
  if (newPassword != server.arg("confirmPassword")) { reply(400, "Passwords do not match."); return; }
  if (!isValidNewPassword(newPassword)) { reply(400, "Password must be 4 to 32 characters with no spaces."); return; }
  if (!storageReady || !savePortalPassword(newPassword)) { reply(500, "Could not save the new password."); return; }

  clearRecovery();
  clearAllAuthorizedDevices();
  reply(200, "Password changed! Redirecting to login...");
}

void handleLogout() {
  if (!requireAuthorizedClient() || !allowCommand()) return;
  uint8_t mac[6] = {};
  if (!getClientMac(mac) || !removeAuthorizedMac(mac)) { reply(500, "Could not log out device."); return; }
  reply(200, "Device logged out.");
}

void handleAuthClear() {
  if (!requireAuthorizedClient() || !allowCommand()) return;
  if (server.arg("ownerPassword") != RECOVERY_PASSWORD) { reply(403, "Incorrect owner password."); return; }
  if (!clearAllAuthorizedDevices()) { reply(500, "Could not clear authorized devices."); return; }
  reply(200, "All authorized devices cleared.");
}

// ========================================
// CAPTIVE PORTAL PAGES
// ========================================

void sendLoginPage() {
  server.sendHeader("Cache-Control", "no-store");
  server.send_P(200, PSTR("text/html; charset=utf-8"), LOGIN_PAGE);
}

void sendForgotPage() {
  server.sendHeader("Cache-Control", "no-store");
  server.send_P(200, PSTR("text/html; charset=utf-8"), FORGOT_PAGE);
}

void sendChangePasswordPage() {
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
  if (isCurrentClientAuthorized()) sendDashboard();
  else sendLoginPage();
}

void redirectToPortal() {
  server.sendHeader("Location", String("http://") + WiFi.softAPIP().toString() + "/", true);
  server.send(302, "text/plain", "");
}

// ========================================
// ESP32-S3 HUB SETUP
// ========================================

void setup() {
  Serial.begin(115200);
  delay(200);

  storageReady = preferences.begin("energy-hub", false);
  loadPortalPassword();
  loadAuthStore();

  nodeHttpMutex = xSemaphoreCreateMutex();
  nodeCacheMutex = xSemaphoreCreateMutex();

  WiFi.onEvent(onWiFiEvent);
  WiFi.mode(WIFI_AP);
  WiFi.softAPConfig(AP_LOCAL_IP, AP_GATEWAY, AP_SUBNET);

  const bool apStarted =
    strlen(AP_PASSWORD) >= 8 ? WiFi.softAP(AP_NAME, AP_PASSWORD) : WiFi.softAP(AP_NAME);

  if (!apStarted) {
    Serial.println("ERROR: Could not start ESP32-S3 Wi-Fi Access Point.");
    return;
  }

  dnsServer.setErrorReplyCode(DNSReplyCode::NoError);
  dnsServer.start(DNS_PORT, "*", WiFi.softAPIP());

  xTaskCreatePinnedToCore(nodePollTask, "node-poll", 6144, nullptr, 1, nullptr, 0);

  server.collectHeaders(commandHeaders, 1);

  server.on("/", HTTP_GET, handlePortalEntry);
  server.on("/forgot", HTTP_GET, sendForgotPage);
  server.on("/change-password", HTTP_GET, sendChangePasswordPage);
  server.on("/auth", HTTP_POST, handleAuth);
  server.on("/recover", HTTP_POST, handleRecover);
  server.on("/change-password", HTTP_POST, handleChangePassword);
  server.on("/logout", HTTP_POST, handleLogout);
  server.on("/auth-clear", HTTP_POST, handleAuthClear);

  // Telemetry & RTC/History endpoints (both /status and /data supported)
  server.on("/status", HTTP_GET, handleHubData);
  server.on("/data", HTTP_GET, handleHubData);

  // Proxied control & RTC/billing endpoints -> ESP32-C6 (192.168.4.50)
  server.on("/control", HTTP_POST, []() { forwardPostToNode("/control"); });
  server.on("/tariff", HTTP_POST, []() { forwardPostToNode("/tariff"); });
  server.on("/limits", HTTP_POST, []() { forwardPostToNode("/limits"); });
  server.on("/sync-time", HTTP_POST, []() { forwardPostToNode("/sync-time"); });
  server.on("/billing", HTTP_POST, []() { forwardPostToNode("/billing"); });
  server.on("/reset-all", HTTP_POST, []() { forwardPostToNode("/reset-all"); });
  server.on("/all-off", HTTP_POST, []() { forwardPostToNode("/all-off"); });

  server.on("/generate_204", HTTP_GET, redirectToPortal);
  server.on("/gen_204", HTTP_GET, redirectToPortal);
  server.on("/hotspot-detect.html", HTTP_GET, redirectToPortal);
  server.on("/ncsi.txt", HTTP_GET, redirectToPortal);
  server.on("/connecttest.txt", HTTP_GET, redirectToPortal);
  server.on("/redirect", HTTP_GET, redirectToPortal);

  server.onNotFound([]() {
    if (server.method() == HTTP_GET) {
      redirectToPortal();
      return;
    }
    reply(404, "Endpoint not found.");
  });

  server.begin();

  Serial.print("ESP32-S3 Hub ready at http://");
  Serial.println(WiFi.softAPIP());
  Serial.print("Polling ESP32-C6 Node at http://");
  Serial.print(NODE_IP_STR);
  Serial.println("/status");
}

// ========================================
// FAST MAIN LOOP
// ========================================

void loop() {
  dnsServer.processNextRequest();
  server.handleClient();
  delay(1);
}
