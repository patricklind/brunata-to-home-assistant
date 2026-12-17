import assert from "node:assert/strict";
import test from "node:test";

const registry = new Map();
globalThis.HTMLElement = class {};
globalThis.customElements = {
  define(name, constructor) {
    if (registry.has(name)) {
      throw new DOMException(
        `the name "${name}" has already been used with this registry`,
        "NotSupportedError",
      );
    }
    registry.set(name, constructor);
  },
  get(name) {
    return registry.get(name);
  },
};

test("panel module can be cache-busted after an integration reload", async () => {
  const moduleUrl = new URL(
    "../custom_components/brunata_online/www/brunata-panel.js",
    import.meta.url,
  );

  await import(`${moduleUrl.href}?load=1`);
  await assert.doesNotReject(import(`${moduleUrl.href}?load=2`));
  assert.equal(typeof customElements.get("brunata-online-panel"), "function");
});

test("reports do not present missing meter history as a complete total or budget", async () => {
  await import("../custom_components/brunata_online/www/brunata-panel.js");
  const Panel = customElements.get("brunata-online-panel");
  const panel = Object.create(Panel.prototype);
  panel._settings = {
    reportPeriod: "week",
    waterBudget: 100,
    heatingBudget: 0,
  };
  panel._t = (key) => key;
  panel._medium = (medium) => medium;
  panel._format = (value, unit) => `${value} ${unit}`;
  const meters = [
    {
      medium: "cold_water",
      unit: "m³",
      history: [
        { date: "2026-07-31", value: 100 },
        { date: "2026-08-07", value: 112 },
        { date: "2026-08-14", value: 130 },
      ],
    },
    { medium: "cold_water", unit: "m³", history: [] },
  ];
  const html = panel._reports(meters);
  assert.match(html, /insufficientHistory/);
  assert.doesNotMatch(html, /<strong>18 m³/);
  assert.doesNotMatch(html, /<progress/);
});

test("manual refresh fetches Brunata data before loading the panel", async () => {
  await import("../custom_components/brunata_online/www/brunata-panel.js");
  const Panel = customElements.get("brunata-online-panel");
  const panel = Object.create(Panel.prototype);
  const calls = [];
  panel._account = 0;
  panel._data = { accounts: [{ entry_id: "home" }] };
  panel._render = () => {};
  panel._migrateLegacySettings = async () => {};
  panel._hass = {
    callWS: async (message) => {
      calls.push(message);
      return { accounts: [], settings: { waterUnit: "L" } };
    },
  };
  await panel._load(false, true);
  assert.deepEqual(calls, [
    {
      type: "call_service",
      domain: "brunata_online",
      service: "refresh",
      service_data: { entry_id: "home" },
    },
    { type: "brunata_online/panel_data" },
  ]);
  assert.equal(panel._settings.waterUnit, "L");
  assert.equal(panel._loading, false);
});

test("litre display keeps water costs based on cubic metres", async () => {
  await import("../custom_components/brunata_online/www/brunata-panel.js");
  const Panel = customElements.get("brunata-online-panel");
  const panel = Object.create(Panel.prototype);
  panel._hass = { language: "en" };
  panel._settings = {
    waterUnit: "L",
    precision: 2,
    waterPrice: 10,
    currency: "EUR",
  };
  assert.equal(panel._format(0.125, "m³"), "125 L");
  assert.equal(panel._format(10, "kWh"), "10 kWh");
  assert.match(panel._cost(0.125, "cold_water", "m³"), /1.25/);
});

test("single reading is shown as insufficient history and litre option is selectable", async () => {
  await import("../custom_components/brunata_online/www/brunata-panel.js");
  const Panel = customElements.get("brunata-online-panel");
  const panel = Object.create(Panel.prototype);
  panel._t = (key) => key;
  panel._points = () => [{ date: "2026-12-16", value: 1 }];
  panel._settings = { waterUnit: "L", currency: "EUR" };
  assert.match(panel._sparkline({}), /insufficientHistory/);
  assert.doesNotMatch(panel._sparkline({}), /<svg/);
  assert.match(panel._settingsView(), /name="waterUnit"/);
  assert.match(panel._settingsView(), /value="L" selected/);
});

test("overview does not sum only the meters with available history", async () => {
  await import("../custom_components/brunata_online/www/brunata-panel.js");
  const Panel = customElements.get("brunata-online-panel");
  const panel = Object.create(Panel.prototype);
  panel._settings = { period: 7, precision: 2, waterUnit: "m³" };
  panel._hass = { language: "en" };
  panel._t = (key) => key;
  panel._medium = (medium) => medium;
  panel._sparkline = () => "";
  panel._reading = () => "";
  const html = panel._overview([
    {
      medium: "cold_water",
      unit: "m³",
      history: [
        { date: "2026-12-10", value: 10 },
        { date: "2026-12-17", value: 13 },
      ],
    },
    { medium: "cold_water", unit: "m³", history: [] },
  ]);
  assert.match(html, /<strong>–<\/strong>/);
  assert.doesNotMatch(html, /<strong>3 m³<\/strong>/);
});
