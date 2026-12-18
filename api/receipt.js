// Посредник для приложения «Учёт продуктов» (Vercel Serverless Function, Node.js).
// Принимает параметры QR-кода фискального чека (i, f, s, t), запрашивает чек
// у ОФД «Казахтелеком» (consumer.oofd.kz) и возвращает его приложению.
// Ходит только на consumer.oofd.kz, отвечает только разрешённым сайтам, ничего не хранит.
//
// Сервер consumer.oofd.kz отдаёт неполную цепочку сертификатов (без промежуточного),
// поэтому промежуточный сертификат GoGetSSL и корневой Sectigo R46 передаются явно.

const https = require('https');
const tls = require('tls');

const GOGETSSL_RSA_DV_CA2 = `-----BEGIN CERTIFICATE-----
MIIGHjCCBAagAwIBAgIRAKmWRHPh0AHswhf4RLEmCdIwDQYJKoZIhvcNAQEMBQAw
XzELMAkGA1UEBhMCR0IxGDAWBgNVBAoTD1NlY3RpZ28gTGltaXRlZDE2MDQGA1UE
AxMtU2VjdGlnbyBQdWJsaWMgU2VydmVyIEF1dGhlbnRpY2F0aW9uIFJvb3QgUjQ2
MB4XDTI1MDgyMDAwMDAwMFoXDTM1MDgxOTIzNTk1OVowQzELMAkGA1UEBhMCTFYx
ETAPBgNVBAoTCEdvR2V0U1NMMSEwHwYDVQQDExhHb0dldFNTTCBSU0EgRFYgU1NM
IENBIDIwggGiMA0GCSqGSIb3DQEBAQUAA4IBjwAwggGKAoIBgQCiZUtexunY9sQY
LmkHHAcaTdLwW2T7S27OAsLp0RtUPtTBBF4hr+79A7AnBFcu00Ls8tDIzUF/OTgd
cDEes/KT3SCBPXbl5Q/9KSbePYsjtUm78fZbPOVcnyh8HSchFSr86jd37PmrrZFe
LFtz0wWVawet0LOmn/agivfFLu+5hzYM0E8HPIDGKFvBK/eO73pPFrskIxGKQ2kc
tvSb3INWm+xSt/41SujxKM6DFN8vh0pGmgJpzaILfbMYA/Pbal0AkLB8e4Hz3yqj
b8C9qJBsQzulJbGW/leNI2Wfp/2aAz5YOM7RW7Pwljo+DAkykaGeDDRAQqLmdLwP
qMO/rNucmIdQLABFTdfYbXboK4LsBnC/ZMYz16D6uJQ52fqAHThZ6Ccn1F1pSJ4t
0wr0N2KonE6SMRfPzPPnjU40Y3zBGKQHK3bM9ZGqbEMctzluLHcxHVz8E+txS4Ir
+8oAsj+cEFHU3sKvj/tRW/PUQCxSyLNR78orpkbzltOu2yp2u9UCAwEAAaOCAW8w
ggFrMB8GA1UdIwQYMBaAFFZzWGSV+ZIasBIqBGJ5oUAViCFJMB0GA1UdDgQWBBSi
OZTYJ7COCvjo6ho3fevC4XepjTAOBgNVHQ8BAf8EBAMCAYYwEgYDVR0TAQH/BAgw
BgEB/wIBADATBgNVHSUEDDAKBggrBgEFBQcDATATBgNVHSAEDDAKMAgGBmeBDAEC
ATBUBgNVHR8ETTBLMEmgR6BFhkNodHRwOi8vY3JsLnNlY3RpZ28uY29tL1NlY3Rp
Z29QdWJsaWNTZXJ2ZXJBdXRoZW50aWNhdGlvblJvb3RSNDYuY3JsMIGEBggrBgEF
BQcBAQR4MHYwTwYIKwYBBQUHMAKGQ2h0dHA6Ly9jcnQuc2VjdGlnby5jb20vU2Vj
dGlnb1B1YmxpY1NlcnZlckF1dGhlbnRpY2F0aW9uUm9vdFI0Ni5wN2MwIwYIKwYB
BQUHMAGGF2h0dHA6Ly9vY3NwLnNlY3RpZ28uY29tMA0GCSqGSIb3DQEBDAUAA4IC
AQA662//hIbvyr34YaNoZVUXu/CDIa5wOTk5hA6YtWEBTwJKyJ4YCYmBBIIRJIn1
hvYHDjbfFnxR/Ovpdt02yugT07H0AjMzK86g6RxikAhmoW0y03FgBFBRyQKy9Vle
vfXLxh+4zUQxzdpr4wGPGonhWiAeQME1p3jzEZT1/kHVSZi21PHKxRa2YTR8IO5w
dwOfbFgyLszDVm5gcWY8X/JUPZLCZq/q/wwIFci/i5A8iCBFEpU2wmSqdkIRgf8B
3PIZmvXkVIdMdupjg8NmM2JRiVBFaYgwwVivYSIukEk+mBlpuJhzN1ueqv56rty6
WfBT/3vz0bjVHUbJIBeIQM2xArTPsUlXyrm85MhZn9LkKE0tWhgDGs+RJsRW4KrH
K0cAPcz2jJKQNvyeC0zlO7qmuGzycMmhDE2r8KGtloNQkb8knmgTUWKhD057o46I
z6ICpIPAaYuyVSfTNgotH27msLomFpDf2tQ/fTh21UWFENR3GmasZZy7xl81sNsP
A8TQq9sI19Q87HmXoudqowrXHfAByqPO2oF9t9DhJArNjTQ2Nep1H28/bO30C8xI
eJgkM52eAQOKagE+ofCbt6ASZk6lUYXssIG5yK0Pd1+v5gk9XpfEpP1zkrMeeSHT
wesst8+Fsnezm88KNuiJcz2dLoSOj0Hhs5AjmdXyMFFFNQ==
-----END CERTIFICATE-----`;
const SECTIGO_ROOT_R46 = `-----BEGIN CERTIFICATE-----
MIIFijCCA3KgAwIBAgIQdY39i658BwD6qSWn4cetFDANBgkqhkiG9w0BAQwFADBf
MQswCQYDVQQGEwJHQjEYMBYGA1UEChMPU2VjdGlnbyBMaW1pdGVkMTYwNAYDVQQD
Ey1TZWN0aWdvIFB1YmxpYyBTZXJ2ZXIgQXV0aGVudGljYXRpb24gUm9vdCBSNDYw
HhcNMjEwMzIyMDAwMDAwWhcNNDYwMzIxMjM1OTU5WjBfMQswCQYDVQQGEwJHQjEY
MBYGA1UEChMPU2VjdGlnbyBMaW1pdGVkMTYwNAYDVQQDEy1TZWN0aWdvIFB1Ymxp
YyBTZXJ2ZXIgQXV0aGVudGljYXRpb24gUm9vdCBSNDYwggIiMA0GCSqGSIb3DQEB
AQUAA4ICDwAwggIKAoICAQCTvtU2UnXYASOgHEdCSe5jtrch/cSV1UgrJnwUUxDa
ef0rty2k1Cz66jLdScK5vQ9IPXtamFSvnl0xdE8H/FAh3aTPaE8bEmNtJZlMKpnz
SDBh+oF8HqcIStw+KxwfGExxqjWMrfhu6DtK2eWUAtaJhBOqbchPM8xQljeSM9xf
iOefVNlI8JhD1mb9nxc4Q8UBUQvX4yMPFF1bFOdLvt30yNoDN9HWOaEhUTCDsG3X
ME6WW5HwcCSrv0WBZEMNvSE6Lzzpng3LILVCJ8zab5vuZDCQOc2TZYEhMbUjUDM3
IuM47fgxMMxF/mL50V0yeUKH32rMVhlATc6qu/m1dkmU8Sf4kaWD5QazYw6A3OAS
VYCmO2a0OYctyPDQ0RTp5A1NDvZdV3LFOxxHVp3i1fuBYYzMTYCQNFu31xR13NgE
SJ/AwSiItOkcyqex8Va3e0lMWeUgFaiEAin6OJRpmkkGj80feRQXEgyDet4fsZfu
+Zd4KKTIRJLpfSYFplhym3kT2BFfrsU4YjRosoYwjviQYZ4ybPUHNs2iTG7sijbt
8uaZFURww3y8nDnAtOFr94MlI1fZEoDlSfB1D++N6xybVCi0ITz8fAr/73trdf+L
HaAZBav6+CuBQug4urv7qv094PPK306Xlynt8xhW6aWWrL3DkJiy4Pmi1KZHQ3xt
zwIDAQABo0IwQDAdBgNVHQ4EFgQUVnNYZJX5khqwEioEYnmhQBWIIUkwDgYDVR0P
AQH/BAQDAgGGMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQEMBQADggIBAC9c
mTz8Bl6MlC5w6tIyMY208FHVvArzZJ8HXtXBc2hkeqK5Duj5XYUtqDdFqij0lgVQ
YKlJfp/imTYpE0RHap1VIDzYm/EDMrraQKFz6oOht0SmDpkBm+S8f74TlH7Kph52
gDY9hAaLMyZlbcp+nv4fjFg4exqDsQ+8FxG75gbMY/qB8oFM2gsQa6H61SilzwZA
Fv97fRheORKkU55+MkIQpiGRqRxOF3yEvJ+M0ejf5lG5Nkc/kLnHvALcWxxPDkjB
JYOcCj+esQMzEhonrPcibCTRAUH4WAP+JWgiH5paPHxsnnVI84HxZmduTILA7rpX
DhjvLpr3Etiga+kFpaHpaPi8TD8SHkXoUsCjvxInebnMMTzD9joiFgOgyY9mpFui
TdaBJQbpdqQACj7LzTWb4OE4y2BThihCQRxEV+ioratF4yUQvNs+ZUH7G6aXD+u5
dHn5HrwdVw1Hr8Mvn4dGp+smWg9WY7ViYG4A++MnESLn/pmPNPW56MORcr3Ywx65
LvKRRFHQV80MNNVIIb/bE/FmJUNS0nAiNs2fxBx1IK1jcmMGDw4nztJqDby1ORrp
0XZ60Vzk50lJLVU3aPAaOpg+VBeHVOmmJ1CJeyAvP/+/oYtKR5j/K3tJPsMpRmAY
QqszKbrAKbkTidOIijlBO8n9pu0f9GBj39ItVQGL
-----END CERTIFICATE-----`;
const CA = [...tls.rootCertificates, GOGETSSL_RSA_DV_CA2, SECTIGO_ROOT_R46];

const ALLOWED_ORIGINS = ['https://hfsmd.github.io', 'http://localhost:8765', 'http://127.0.0.1:8765'];
const RULES = {
  i: /^\d{1,20}$/,
  f: /^\d{1,20}$/,
  s: /^\d{1,12}(\.\d{1,2})?$/,
  t: /^\d{8}T\d{4,6}$/,
};

module.exports = (req, res) => {
  const origin = req.headers.origin || '';
  res.setHeader('Access-Control-Allow-Origin', ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0]);
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  res.setHeader('Vary', 'Origin');
  if (req.method === 'OPTIONS') { res.statusCode = 204; return res.end(); }
  if (req.method !== 'GET') return send(res, 405, { error: 'method' });

  const url = new URL(req.url, 'http://localhost');
  const p = {};
  for (const k of Object.keys(RULES)) {
    const v = (url.searchParams.get(k) || '').trim();
    if (!RULES[k].test(v)) return send(res, 400, { error: 'bad_params', param: k });
    p[k] = v;
  }
  const path = '/api/consumer-proxy/api/tickets/get-by-url?' + new URLSearchParams({ f: p.f, i: p.i, s: p.s, t: p.t });

  const up = https.request({ host: 'consumer.oofd.kz', path, method: 'GET', headers: { Accept: 'application/json' }, ca: CA, timeout: 15000 }, r => {
    const chunks = [];
    r.on('data', c => chunks.push(c));
    r.on('end', () => {
      res.statusCode = r.statusCode || 502;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Cache-Control', r.statusCode === 200 ? 'public, s-maxage=86400' : 'no-store');
      res.end(Buffer.concat(chunks));
    });
  });
  up.on('timeout', () => up.destroy(new Error('timeout')));
  up.on('error', e => { if (!res.headersSent) send(res, 502, { error: 'upstream', detail: String(e.code || e.message).slice(0, 80) }); });
  up.end();
};

function send(res, status, obj) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(obj));
}
