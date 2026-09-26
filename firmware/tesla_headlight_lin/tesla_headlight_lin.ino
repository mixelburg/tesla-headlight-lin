/*
 * tesla_headlight_lin.ino — LIN master for Tesla headlight experiments (ESP32)
 *
 * Что делает:
 *   - генерирует LIN-кадры (break + 0x55 sync + Protected ID + данные + checksum)
 *   - умеет посылать master-кадры (мы отдаём данные) и slave-кадры (шлём заголовок, читаем ответ)
 *   - пресеты команд фар (взяты из публичного разбора Tesla S/X — ПРОВЕРЯТЬ на своём блоке)
 *   - режим SCAN: перебор LIN ID 0x00..0x3F с наблюдением, кто из них вообще отвечает
 *   - режим SNIFF: пассивное слушание шины (грубо, для быстрой прикидки)
 *   - LEVEL: замер уровня на линии без осциллографа (есть ли подтяжка, есть ли активность)
 *   - WAKE: управляемый доминантный импульс (проверка, просыпается ли блок)
 *   - веб-интерфейс по Wi-Fi (AP или STA) + консоль по USB
 *
 * ВАЖНО: ESP32 НЕЛЬЗЯ подключать к шине LIN напрямую.
 *   Нужен LIN-трансивер (TJA1027 / TJA1021+level shifter / MCP2004A breakout).
 *   ESP32 TX -> TXD трансивера, ESP32 RX <- RXD трансивера, GND общий,
 *   LIN-пин трансивера -> LIN-пин фары, отдельное питание 12 В на фару.
 *
 * Плата: ESP32 (любая), Arduino-ESP32 core.
 */

#include <WiFi.h>
#include <WebServer.h>
#include <esp_idf_version.h>
#include <driver/uart.h>     // uart_param_config / uart_set_pin / uart_driver_install:
#include <driver/gpio.h>     // в arduino-esp32 3.x их больше не тянут через Arduino.h

// ---------------------------------------------------------------- настройки
#define LIN_UART          UART_NUM_2 // используем UART2 (тип uart_port_t, не просто 2)
#define LIN_TX_PIN        17
#define LIN_RX_PIN        16
#define LIN_EN_PIN        4          // SLP_N / EN трансивера (для TJA1021: держать HIGH)
#define LIN_EN_ACTIVE_HIGH 1

#define LIN_BAUD          19200      // рабочая скорость (у Tesla на этих шинах — 19200)
#define LIN_BREAK_BAUD    ((LIN_BAUD * 9) / 13)   // = 13292, даёт ~13 бит доминанты
#define LIN_ENHANCED_CS   1          // 1 = checksum включает PID (LIN 2.x), 0 = только данные (LIN 1.3)

// Аварийный режим «без обвязки»: один пин ESP32 в open-drain, в линию — 1 резистор.
// ВНИМАНИЕ: кадры он передавать НЕ может — пин держит шину в рецессиве на ~6.4 В (блок ждёт >8.64 В)
// и видит постоянный доминант/fault. Годен только для команд `wake` и `level`.
// Для кадров нужен трансивер. Расчёт: README §1.2 и docs/protocol-notes.md §6. 1 = включить.
#define LIN_SINGLE_PIN_HACK 0

// Трансивер с 5-вольтовой логикой (TJA1020/1021, MCP2003/2004 и подобные):
// 1 = держать TX в open-drain и поставить 10 к с TX на питание трансивера (5 В).
#define LIN_TX_OPEN_DRAIN 0

#define WIFI_AP_SSID      "TeslaLIN"
#define WIFI_AP_PASS      "teslalin123"   // минимум 8 символов
#define WIFI_STA_SSID     ""              // пусто = только AP
#define WIFI_STA_PASS     ""

// ------------------------------------------------------------------ пресеты
// Данные из публичного брутфорса Tesla S/X (TMC, июнь 2026). ID кадра в тексте
// публикации не был указан (он был на скриншоте) — подставь через команду `id`.
// Для 8-байтовых прошивок добавить 00 в конец (флаг `len 8`).
struct Preset { const char* name; uint8_t data[8]; uint8_t len; };
Preset PRESETS[] = {
  {"off",          {0x20,0x48,0x02,0x54,0x00,0x00,0x00,0x00}, 7},
  {"drl",          {0x21,0x48,0x02,0x54,0x00,0x00,0x00,0x00}, 7},
  {"park",         {0x22,0x48,0x02,0x54,0x00,0x00,0x00,0x00}, 7},
  {"park_turn",    {0x32,0x48,0x02,0x54,0x00,0x00,0x00,0x00}, 7},
  {"low",          {0x24,0x48,0x02,0x54,0x00,0x00,0x00,0x00}, 7},
  {"low_park",     {0x26,0x48,0x02,0x54,0x00,0x00,0x00,0x00}, 7},
  {"low_turn_park",{0x36,0x48,0x02,0x54,0x00,0x00,0x00,0x00}, 7},
  {"high_park",    {0x2E,0x48,0x02,0x54,0x00,0x00,0x00,0x00}, 7},
  {"high_park_turn",{0x3E,0x48,0x02,0x54,0x00,0x00,0x00,0x00},7},
  {"region_lhd",   {0x2E,0x00,0x00,0x00,0x00,0x00,0x00,0x00}, 7},  // ID 0x24 по данным сообщества
  {"tesla_text",   {0x00,0x00,0x00,0x00,0x00,0x00,0x03,0x00}, 8},  // байт 7 = 03 на 8-байтовой прошивке
};
const int PRESET_COUNT = sizeof(PRESETS) / sizeof(PRESETS[0]);

// ------------------------------------------------------------------ состояние
uint8_t  gId        = 0x24;     // ID кадра (подлежит проверке!)
uint8_t  gLen       = 7;        // 7 или 8 байт данных
bool     gEnhanced  = LIN_ENHANCED_CS;
uint16_t gPeriodMs  = 20;       // период отправки в авто-режиме
bool     gAuto      = false;    // авто-повтор текущего кадра
bool     gAutoSlave = false;    // 1 = кадр slave-ответа (шлём только заголовок и читаем)
uint8_t  gData[8]   = {0x20,0x48,0x02,0x54,0x00,0x00,0x00,0x00};
String   gLastMsg   = "-";
unsigned long gLastTx = 0;

WebServer server(80);

// ------------------------------------------------------------------ LIN слой
uint8_t linParity(uint8_t id) {
  // id — 6 бит; P0 = ID0^ID1^ID2^ID4, P1 = !(ID1^ID3^ID4^ID5)
  uint8_t id0 = (id >> 0) & 1, id1 = (id >> 1) & 1, id2 = (id >> 2) & 1,
          id3 = (id >> 3) & 1, id4 = (id >> 4) & 1, id5 = (id >> 5) & 1;
  uint8_t p0 = id0 ^ id1 ^ id2 ^ id4;
  uint8_t p1 = !(id1 ^ id3 ^ id4 ^ id5) & 1;
  return ((p1 << 7) | (p0 << 6) | (id & 0x3F));
}

uint8_t linChecksum(uint8_t pid, const uint8_t* d, uint8_t len, bool enhanced) {
  uint16_t sum = 0;
  if (enhanced) sum += pid;
  for (uint8_t i = 0; i < len; i++) sum += d[i];
  while (sum > 0xFF) sum = (sum & 0xFF) + (sum >> 8);   // end-around carry
  return (uint8_t)(~sum & 0xFF);
}

void linBreak() {
  // 13+ бит доминанты: временно снижаем скорость и шлём нулевой байт
  uart_set_baudrate(LIN_UART, LIN_BREAK_BAUD);
  uint8_t zero = 0x00;
  uart_write_bytes(LIN_UART, (const char*)&zero, 1);
  uart_wait_tx_done(LIN_UART, pdMS_TO_TICKS(20));
  uart_set_baudrate(LIN_UART, LIN_BAUD);
}

// Отправка кадра. Если slaveFrame=true — шлём только заголовок и читаем ответ ведомого.
void linSend(uint8_t id, const uint8_t* data, uint8_t len, bool enhanced, bool slaveFrame) {
  uint8_t pid = linParity(id);

  if (slaveFrame) uart_flush_input(LIN_UART);   // очистка до кадра, чтобы не поймать старый мусор
  linBreak();
  uint8_t hdr[2] = {0x55, pid};
  uart_write_bytes(LIN_UART, (const char*)hdr, 2);
  uart_wait_tx_done(LIN_UART, pdMS_TO_TICKS(20));

  char line[256];
  int n = snprintf(line, sizeof(line), "TX id=0x%02X pid=0x%02X ", id, pid);

  if (slaveFrame) {
    // заголовок отдан, читаем ответ ведомого: len данных + checksum
    uint8_t buf[10] = {0};
    int got = uart_read_bytes(LIN_UART, buf, len + 1, pdMS_TO_TICKS(35));
    n += snprintf(line + n, sizeof(line) - n, "RX(%d)=", got);
    for (int i = 0; i < got && n < (int)sizeof(line) - 4; i++)
      n += snprintf(line + n, sizeof(line) - n, "%02X ", buf[i]);
    if (got == len + 1) {
      uint8_t expect = linChecksum(pid, buf, len, enhanced);
      n += snprintf(line + n, sizeof(line) - n, "| cs %s", buf[len] == expect ? "OK" : "BAD");
    }
  } else {
    uint8_t frame[9];
    for (uint8_t i = 0; i < len; i++) frame[i] = data[i];
    frame[len] = linChecksum(pid, data, len, enhanced);
    uart_write_bytes(LIN_UART, (const char*)frame, len + 1);
    uart_wait_tx_done(LIN_UART, pdMS_TO_TICKS(20));
    n += snprintf(line + n, sizeof(line) - n, "data=");
    for (uint8_t i = 0; i < len; i++)
      n += snprintf(line + n, sizeof(line) - n, "%02X ", data[i]);
    n += snprintf(line + n, sizeof(line) - n, "cs=%02X", frame[len]);
  }

  gLastMsg = String(line);
  Serial.println(line);
}

// Пассивное слушание: печатаем всё, что приходит, с таймстампом
void linSniff(unsigned long ms) {
  unsigned long t0 = millis();
  Serial.printf("SNIFF %lu ms @%d baud...\n", ms, LIN_BAUD);
  uint8_t buf[64];
  while (millis() - t0 < ms) {
    int got = uart_read_bytes(LIN_UART, buf, sizeof(buf), pdMS_TO_TICKS(20));
    if (got > 0) {
      Serial.printf("[%8lu] ", millis() - t0);
      for (int i = 0; i < got; i++) Serial.printf("%02X ", buf[i]);
      Serial.println();
    }
  }
  Serial.println("SNIFF done");
}

// Перебор ID: шлём один и тот же payload по всем ID и смотрим, кто отвечает
void linScan() {
  uint8_t probe[8] = {0x20,0x48,0x02,0x54,0x00,0x00,0x00,0x00};
  Serial.println("SCAN: перебор ID 0x00..0x3F, слушаем ответы...");
  for (uint8_t id = 0; id <= 0x3F; id++) {
    uint8_t pid = linParity(id);
    linBreak();
    uint8_t hdr[2] = {0x55, pid};
    uart_write_bytes(LIN_UART, (const char*)hdr, 2);
    uart_wait_tx_done(LIN_UART, pdMS_TO_TICKS(20));
    uint8_t buf[10] = {0};
    uart_flush_input(LIN_UART);
    int got = uart_read_bytes(LIN_UART, buf, 9, pdMS_TO_TICKS(12));
    if (got > 0) {
      Serial.printf("  id=0x%02X pid=0x%02X -> %d байт: ", id, pid, got);
      for (int i = 0; i < got; i++) Serial.printf("%02X ", buf[i]);
      Serial.println();
    }
    delay(5);
    // каждые 8 ID — ещё и попытка «разбудить» payload'ом пресета
    if (id % 8 == 0) linSend(id, probe, 7, gEnhanced, false);
  }
  Serial.println("SCAN done");
}

// Самотест обвязки: шлём кадр и читаем его же эхо с линии.
// Проверяет всю физику (драйвер + приёмник) ДО подключения фары.
void linSelfTest() {
  if (gAutoSlave) { Serial.println("selftest: сначала slave off"); return; }
  uint8_t pid = linParity(gId);
  uint8_t frame[9];
  for (uint8_t i = 0; i < gLen; i++) frame[i] = gData[i];
  frame[gLen] = linChecksum(pid, gData, gLen, gEnhanced);

  uart_flush_input(LIN_UART);
  linBreak();
  uint8_t hdr[2] = {0x55, pid};
  uart_write_bytes(LIN_UART, (const char*)hdr, 2);
  uart_write_bytes(LIN_UART, (const char*)frame, gLen + 1);
  uart_wait_tx_done(LIN_UART, pdMS_TO_TICKS(30));

  uint8_t buf[24] = {0};
  int got = uart_read_bytes(LIN_UART, buf, sizeof(buf) - 1, pdMS_TO_TICKS(50));

  Serial.printf("SELFTEST id=0x%02X pid=0x%02X\n  отправлено: 55 ", gId, pid);
  for (uint8_t i = 0; i < gLen + 1; i++) Serial.printf("%02X ", frame[i]);
  Serial.printf("\n  принято(%d): ", got);
  for (int i = 0; i < got; i++) Serial.printf("%02X ", buf[i]);

  // ищем в эхе последовательность 0x55 PID — это признак, что драйвер и приёмник живы
  bool syncSeen = false;
  for (int i = 0; i + 1 < got; i++) {
    if (buf[i] == 0x55 && buf[i + 1] == pid) { syncSeen = true; break; }
  }
  bool dataSeen = false;
  for (int i = 0; i + gLen <= got; i++) {
    bool m = true;
    for (uint8_t j = 0; j < gLen; j++) if (buf[i + j] != gData[j]) { m = false; break; }
    if (m) { dataSeen = true; break; }
  }
  Serial.printf("\n  синхро-байт с PID: %s | данные: %s\n",
                syncSeen ? "НАЙДЕНЫ" : "нет", dataSeen ? "НАЙДЕНЫ" : "нет");
  if (!syncSeen && !dataSeen)
    Serial.println("  -> обвязка не слышит сама себя: проверь подтяжку 1к на 12 В, приёмник (оптрон/делитель) и общий GND");
  else
    Serial.println("  -> физика в порядке, можно подключать фару");
  gLastMsg = String("selftest: ") + (syncSeen || dataSeen ? "OK" : "FAIL");
}

void sendCurrent() {
  linSend(gId, gData, gLen, gEnhanced, gAutoSlave);
}

// ------------------------------------------------- замер уровня на линии
// Работает без осциллографа: читаем состояние самого пина (входной буфер пина
// активен всегда, даже когда UART им управляет). По проценту единиц видно,
// есть ли внешняя подтяжка, а по длинным нулям — идёт ли обмен.
void linLineLevel(uint16_t ms) {
  unsigned long t1 = millis() + ms;
  uint32_t hi = 0, lo = 0, curLow = 0, maxLow = 0, edges = 0;
  int prev = -1;
  const uint16_t STEP_US = 20;               // ~50 кГц выборки
  while ((long)(millis() - t1) < 0) {
    int lv = gpio_get_level((gpio_num_t)LIN_TX_PIN);
    if (lv) { hi++; if (curLow > maxLow) maxLow = curLow; curLow = 0; }
    else    { lo++; curLow++; }
    if (prev >= 0 && lv != prev) edges++;
    prev = lv;
    delayMicroseconds(STEP_US);
  }
  if (curLow > maxLow) maxLow = curLow;
  uint32_t total = hi + lo + 1;
  float hiPct = 100.0f * (float)hi / (float)total;
  Serial.printf("LEVEL %u мс: рецессив(HIGH) %.1f%%, доминант(LOW) %.1f%%, переходов %u, самый длинный LOW ~%u мкс\n",
                (unsigned)ms, hiPct, 100.0f - hiPct, (unsigned)edges, (unsigned)(maxLow * STEP_US));
  if (hiPct > 99.0f)
    Serial.println("  -> линия в покое стоит высоко: внешняя подтяжка со стороны фары есть, шина чистая");
  else if (hiPct > 60.0f)
    Serial.println("  -> на линии есть доминантные импульсы: либо фара что-то отвечает, либо помеха");
  else if (hiPct < 20.0f)
    Serial.println("  -> линия почти всё время в нуле: либо прижата к земле, либо нет подтяжки (12 В на фару подано?)");
  else
    Serial.println("  -> линия висит между уровнями: нет нормальной подтяжки со стороны фары");
  gLastMsg = String("level: HIGH ") + String(hiPct, 1) + "%, edges=" + String(edges);
}

// ------------------------------------------------- управляемый wake-импульс
// Прижимаем линию к земле на заданное время (аналог «кратковременно замкнуть
// LIN на GND»). Делается медленным baud: один байт 0x00 = start + 8 нулевых
// бит = 9 бит непрерывного доминанта.
void linWakePulse(uint16_t ms) {
  if (ms < 1) ms = 1;
  if (ms > 1000) ms = 1000;                  // дольше — повторить команду (ограничение делителя baud)
  uint32_t baud = 9000UL / ms;               // 9 бит * (1000/baud) мс = ms
  if (baud < 10) baud = 10;
  uart_wait_tx_done(LIN_UART, pdMS_TO_TICKS(50));
  uart_set_baudrate(LIN_UART, baud);
  uint8_t z = 0x00;
  uart_write_bytes(LIN_UART, (const char*)&z, 1);
  uart_wait_tx_done(LIN_UART, pdMS_TO_TICKS(ms + 300));
  uart_set_baudrate(LIN_UART, LIN_BAUD);
  uart_flush_input(LIN_UART);
  Serial.printf("WAKE: держал линию в доминанте ~%u мс (baud %u)\n", (unsigned)(9000UL / baud), (unsigned)baud);
  Serial.println("  -> смотри ток на блоке питания: скачок после отпускания = блок проснулся и ждёт кадры");
  gLastMsg = String("wake ") + ms + " ms";
}

// ------------------------------------------------------------------ консоль
void printHelp() {
  Serial.println();
  Serial.println("Команды:");
  Serial.println("  id <hex>          ID кадра, например id 24");
  Serial.println("  len <7|8>         длина данных");
  Serial.println("  enh <0|1>         checksum с PID (LIN2.x) или без (LIN1.3)");
  Serial.println("  rate <ms>         период авто-отправки");
  Serial.println("  auto on|off       авто-повтор текущего кадра");
  Serial.println("  slave on|off      кадр slave-ответа (шлём заголовок, читаем ответ)");
  Serial.println("  send <hex...>     данные вручную, например: send 21 48 02 54 00 00 00");
  Serial.println("  preset <имя>      посмотреть пресеты: presets");
  Serial.println("  presets           список пресетов");
  Serial.println("  scan              перебор ID 0x00..0x3F");
  Serial.println("  sweep             перебор первого байта 0x20..0x3F при хвосте 48 02 54 00 00 00");
  Serial.println("  sniff <ms>        пассивное слушание шины");
  Serial.println("  selftest          проверить обвязку: шлём кадр и читаем своё эхо с линии");
  Serial.println("  level [ms]        замер уровня на линии: есть ли подтяжка и активность (по умолч. 1000)");
  Serial.println("  wake [ms]         прижать линию к земле на ms мс (wake-импульс, по умолч. 500)");
  Serial.println("  once              отправить текущий кадр один раз");
  Serial.println("  status            текущие параметры");
}

void printPresets() {
  Serial.println("Пресеты:");
  for (int i = 0; i < PRESET_COUNT; i++) {
    Serial.printf("  %-16s ", PRESETS[i].name);
    for (int j = 0; j < PRESETS[i].len; j++) Serial.printf("%02X ", PRESETS[i].data[j]);
    Serial.println();
  }
}

int hexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

void handleCommand(String s) {
  s.trim();
  if (!s.length()) return;
  String cmd = s, arg = "";
  int sp = s.indexOf(' ');
  if (sp > 0) { cmd = s.substring(0, sp); arg = s.substring(sp + 1); arg.trim(); }
  cmd.toLowerCase();

  if (cmd == "help") { printHelp(); }
  else if (cmd == "id") { gId = (uint8_t) strtol(arg.c_str(), NULL, 16) & 0x3F; Serial.printf("id=0x%02X\n", gId); }
  else if (cmd == "len") { gLen = (uint8_t) constrain(arg.toInt(), 1, 8); Serial.printf("len=%d\n", gLen); }
  else if (cmd == "enh") { gEnhanced = arg.toInt() != 0; Serial.printf("enh=%d\n", gEnhanced); }
  else if (cmd == "rate") { gPeriodMs = (uint16_t) max((long)5, (long)arg.toInt()); Serial.printf("rate=%d ms\n", gPeriodMs); }
  else if (cmd == "auto") { gAuto = arg.equalsIgnoreCase("on"); Serial.printf("auto=%d\n", gAuto); }
  else if (cmd == "slave") { gAutoSlave = arg.equalsIgnoreCase("on"); Serial.printf("slave=%d\n", gAutoSlave); }
  else if (cmd == "once") { sendCurrent(); }
  else if (cmd == "scan") { linScan(); }
  else if (cmd == "sweep") {
    // перебор первого байта 0x20..0x3F при фиксированном хвосте payload
    // (по данным S/X именно первый байт задаёт режим света)
    Serial.println("SWEEP: первый байт 0x20..0x3F, хвост 48 02 54 00 00 00");
    for (uint8_t b = 0x20; b <= 0x3F; b++) {
      uint8_t d[7] = {b, 0x48, 0x02, 0x54, 0x00, 0x00, 0x00};
      memcpy(gData, d, 7); gLen = 7;
      Serial.printf("  byte0=0x%02X\n", b);
      sendCurrent();
      delay(700);
    }
    Serial.println("SWEEP done");
  }
  else if (cmd == "sniff") { linSniff(arg.length() ? arg.toInt() : 5000); }
  else if (cmd == "selftest") { linSelfTest(); }
  else if (cmd == "level") { linLineLevel(arg.length() ? (uint16_t)arg.toInt() : 1000); }
  else if (cmd == "wake")  { linWakePulse(arg.length() ? (uint16_t)arg.toInt() : 500); }
  else if (cmd == "presets") { printPresets(); }
  else if (cmd == "status") {
    Serial.printf("id=0x%02X len=%d enh=%d rate=%d auto=%d slave=%d\n", gId, gLen, gEnhanced, gPeriodMs, gAuto, gAutoSlave);
  }
  else if (cmd == "preset") {
    for (int i = 0; i < PRESET_COUNT; i++) {
      if (arg.equalsIgnoreCase(PRESETS[i].name)) {
        memcpy(gData, PRESETS[i].data, 8);
        gLen = PRESETS[i].len;
        gAutoSlave = false;
        Serial.printf("preset %s -> ", PRESETS[i].name);
        for (int j = 0; j < gLen; j++) Serial.printf("%02X ", gData[j]);
        Serial.println();
        sendCurrent();
        return;
      }
    }
    Serial.println("нет такого пресета (presets)");
  }
  else if (cmd == "send" || cmd == "raw") {
    uint8_t tmp[8]; int n = 0; int i = 0;
    while (i < (int)arg.length() && n < 8) {
      while (i < (int)arg.length() && arg[i] == ' ') i++;
      int hi = hexVal(arg[i]), lo = (i + 1 < (int)arg.length()) ? hexVal(arg[i + 1]) : -1;
      if (hi < 0 || lo < 0) break;
      tmp[n++] = (uint8_t)((hi << 4) | lo);
      i += 2;
    }
    if (n == 0) { Serial.println("не разобрал hex"); return; }
    memset(gData, 0, 8);
    memcpy(gData, tmp, n);
    gLen = n;
    Serial.printf("отправляю %d байт\n", n);
    sendCurrent();
  }
  else Serial.println("неизвестная команда (help)");
}

// ------------------------------------------------------------------ веб
const char PAGE[] PROGMEM = R"HTML(<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Tesla Headlight LIN</title>
<style>body{font-family:system-ui,sans-serif;margin:16px;background:#111;color:#eee}
button{padding:10px 14px;margin:4px;font-size:15px;border-radius:8px;border:1px solid #444;background:#1e1e1e;color:#eee;cursor:pointer}
button:hover{background:#2b2b2b}input{background:#1e1e1e;color:#eee;border:1px solid #444;border-radius:6px;padding:6px;width:90px}
pre{background:#1b1b1b;padding:10px;border-radius:8px;white-space:pre-wrap;font-size:12px;max-height:40vh;overflow:auto}
label{display:inline-block;margin:6px 10px 6px 0}</style></head><body>
<h2>Tesla Headlight LIN</h2>
<div><label>ID <input id="id" value="24"></label><label>len <input id="len" value="7"></label>
<label>rate <input id="rate" value="20"></label>
<label><input type="checkbox" id="auto"> авто</label></div>
<div id="btns"></div>
<div><h4>Вручную (hex)</h4><input id="raw" style="width:70%" placeholder="21 48 02 54 00 00 00">
<button onclick="sendRaw()">Отправить</button></div>
<div><h4>Диагностика</h4><button onclick="api('/selftest')">Самотест обвязки</button>
<button onclick="api('/scan')">Перебор ID</button>
<button onclick="api('/sweep')">Перебор byte0</button>
<button onclick="api('/sniff')">Слушать шину 5с</button>
<button onclick="api('/level?ms=1000')">Уровень на линии</button>
<button onclick="api('/wake?ms=500')">Wake-импульс 0,5с</button>
<button onclick="api('/status')">Статус</button></div>
<pre id="log">...</pre>
<script>
const presets=["off","drl","park","park_turn","low","low_park","low_turn_park","high_park","high_park_turn","region_lhd","tesla_text"];
const b=document.getElementById('btns');
presets.forEach(p=>{const x=document.createElement('button');x.textContent=p;x.onclick=()=>api('/preset?name='+p);b.appendChild(x);});
function api(u){fetch(u).then(r=>r.text()).then(t=>{document.getElementById('log').textContent=t;});}
function apply(){api('/set?id='+id.value+'&len='+len.value+'&rate='+rate.value+'&auto='+(document.getElementById('auto').checked?1:0));}
document.querySelectorAll('input').forEach(i=>i.onchange=apply);
function sendRaw(){api('/raw?data='+encodeURIComponent(document.getElementById('raw').value));}
setInterval(()=>fetch('/log').then(r=>r.text()).then(t=>document.getElementById('log').textContent=t),2000);
</script></body></html>)HTML";

void webSetup() {
  if (strlen(WIFI_STA_SSID) > 0) {
    WiFi.mode(WIFI_STA);
    WiFi.begin(WIFI_STA_SSID, WIFI_STA_PASS);
    Serial.print("Wi-Fi STA");
    for (int i = 0; i < 30 && WiFi.status() != WL_CONNECTED; i++) { delay(500); Serial.print("."); }
    Serial.println();
  }
  if (WiFi.status() != WL_CONNECTED) {
    WiFi.mode(WIFI_AP);
    WiFi.softAP(WIFI_AP_SSID, WIFI_AP_PASS);
  }
  Serial.print("Web UI: http://"); Serial.println(WiFi.localIP().toString() == "0.0.0.0" ? WiFi.softAPIP().toString() : WiFi.localIP().toString());

  server.on("/", []() { server.send_P(200, "text/html", PAGE); });
  server.on("/log", []() { server.send(200, "text/plain", gLastMsg); });
  server.on("/set", []() {
    if (server.hasArg("id"))   gId = (uint8_t) strtol(server.arg("id").c_str(), NULL, 16) & 0x3F;
    if (server.hasArg("len"))  gLen = (uint8_t) constrain(server.arg("len").toInt(), 1, 8);
    if (server.hasArg("rate")) gPeriodMs = (uint16_t) max((long)5, (long)server.arg("rate").toInt());
    if (server.hasArg("auto")) gAuto = server.arg("auto") == "1";
    server.send(200, "text/plain", "ok id=0x" + String(gId, HEX) + " len=" + String(gLen) + " rate=" + String(gPeriodMs) + " auto=" + String(gAuto));
  });
  server.on("/preset", []() {
    String name = server.arg("name");
    for (int i = 0; i < PRESET_COUNT; i++) {
      if (name.equalsIgnoreCase(PRESETS[i].name)) {
        memcpy(gData, PRESETS[i].data, 8);
        gLen = PRESETS[i].len;
        gAutoSlave = false;
        sendCurrent();
        server.send(200, "text/plain", gLastMsg);
        return;
      }
    }
    server.send(404, "text/plain", "нет такого пресета");
  });
  server.on("/raw", []() {
    String a = server.arg("data"); String cmd = "send " + a;
    int before = gLastMsg.length();
    handleCommand(cmd);
    server.send(200, "text/plain", gLastMsg);
    (void)before;
  });
  server.on("/scan", []() { linScan(); server.send(200, "text/plain", "scan завершён, смотри USB-консоль"); });
  server.on("/sweep", []() {
    for (uint8_t b = 0x20; b <= 0x3F; b++) {
      uint8_t d[7] = {b, 0x48, 0x02, 0x54, 0x00, 0x00, 0x00};
      memcpy(gData, d, 7); gLen = 7;
      sendCurrent();
      delay(700);
    }
    server.send(200, "text/plain", "sweep завершён (byte0 0x20..0x3F), смотри USB-консоль");
  });
  server.on("/sniff", []() { linSniff(5000); server.send(200, "text/plain", "sniff завершён, смотри USB-консоль"); });
  server.on("/selftest", []() { linSelfTest(); server.send(200, "text/plain", gLastMsg); });
  server.on("/level", []() { linLineLevel(server.hasArg("ms") ? (uint16_t)server.arg("ms").toInt() : 1000); server.send(200, "text/plain", gLastMsg); });
  server.on("/wake", []() { linWakePulse(server.hasArg("ms") ? (uint16_t)server.arg("ms").toInt() : 500); server.send(200, "text/plain", gLastMsg); });
  server.on("/status", []() {
    server.send(200, "text/plain", "id=0x" + String(gId, HEX) + " len=" + String(gLen) +
                " enh=" + String(gEnhanced) + " rate=" + String(gPeriodMs) +
                " auto=" + String(gAuto) + " slave=" + String(gAutoSlave));
  });
  server.begin();
  Serial.println("Web-сервер запущен");
}

// ------------------------------------------------------------------ setup/loop
void setup() {
  Serial.begin(115200);
  delay(400);
  Serial.println("\n=== Tesla Headlight LIN master ===");

  // разрешение трансивера (SLP_N у TJA102x держать в HIGH)
  pinMode(LIN_EN_PIN, OUTPUT);
  digitalWrite(LIN_EN_PIN, LIN_EN_ACTIVE_HIGH ? HIGH : LOW);

  uart_config_t cfg = {};
  cfg.baud_rate = LIN_BAUD;
  cfg.data_bits = UART_DATA_8_BITS;
  cfg.parity    = UART_PARITY_DISABLE;
  cfg.stop_bits = UART_STOP_BITS_1;
  cfg.flow_ctrl = UART_HW_FLOWCTRL_DISABLE;
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
  cfg.source_clk = UART_SCLK_DEFAULT;   // IDF 5.x
#else
  cfg.source_clk = UART_SCLK_APB;       // IDF 4.x (старые версии arduino-esp32)
#endif
  uart_param_config(LIN_UART, &cfg);
#if LIN_SINGLE_PIN_HACK
  // один пин и на приём, и на передачу; после настройки переводим его в open-drain,
  // чтобы UART никогда не «толкал» линию вверх — только отпускал её (рецессив)
  uart_set_pin(LIN_UART, LIN_TX_PIN, LIN_TX_PIN, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
  uart_driver_install(LIN_UART, 512, 512, 0, NULL, 0);
  pinMode(LIN_TX_PIN, OUTPUT_OPEN_DRAIN);
  digitalWrite(LIN_TX_PIN, HIGH);   // отпущено = рецессив
  Serial.println("ВНИМАНИЕ: включён аварийный режим LIN_SINGLE_PIN_HACK (один пин, open-drain)");
#else
  uart_set_pin(LIN_UART, LIN_TX_PIN, LIN_RX_PIN, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
  uart_driver_install(LIN_UART, 512, 512, 0, NULL, 0);
#if LIN_TX_OPEN_DRAIN
  // для трансиверов с 5-вольтовой логикой: «1» на пине = линия отпущена,
  // высокий уровень 5 В даёт внешний резистор 10 к на питание трансивера
  pinMode(LIN_TX_PIN, OUTPUT_OPEN_DRAIN);
  digitalWrite(LIN_TX_PIN, HIGH);
  Serial.println("TX в режиме open-drain (для 5-вольтового трансивера)");
#endif
#endif

  printHelp();
  Serial.printf("старт: id=0x%02X len=%d enh=%d rate=%d\n", gId, gLen, gEnhanced, gPeriodMs);

  webSetup();
}

void loop() {
  server.handleClient();

  if (Serial.available()) {
    String s = Serial.readStringUntil('\n');
    handleCommand(s);
  }

  if (gAuto && millis() - gLastTx >= gPeriodMs) {
    gLastTx = millis();
    sendCurrent();
  }
}
