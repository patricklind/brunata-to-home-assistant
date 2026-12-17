import assert from "node:assert/strict";
import test from "node:test";

import {
  budgetProgress,
  comparison,
  consumptionDelta,
  csvCell,
  displayQuantity,
  formatReadingDate,
  groupCompatibleMeters,
  periodPoints,
  unitPrice,
} from "../custom_components/brunata_online/www/panel-model.js";

test("compares equal rolling periods", () => {
  const history = [
    { date: "2026-07-31", value: 100 },
    { date: "2026-08-07", value: 112 },
    { date: "2026-08-14", value: 130 },
  ];
  assert.deepEqual(comparison(history, 7), {
    current: 18,
    previous: 12,
    changePercent: 50,
  });
});

test("calculates safe monthly budget progress", () => {
  assert.deepEqual(budgetProgress(25, 100), {
    consumed: 25,
    budget: 100,
    remaining: 75,
    percent: 25,
  });
  assert.equal(budgetProgress(25, 0), null);
  assert.equal(budgetProgress(null, 100), null);
  assert.equal(budgetProgress(undefined, 100), null);
  assert.equal(budgetProgress(0, 100).percent, 0);
});

test("ignores missing values instead of converting them to zero", () => {
  assert.equal(
    comparison(
      [
        { date: "2026-07-31", value: null },
        { date: "2026-08-07", value: 112 },
        { date: "2026-08-14", value: 130 },
      ],
      7,
    ),
    null,
  );
});

test("rejects resets inside a window even after the counter recovers", () => {
  const history = [
    { date: "2026-07-31", value: 100 },
    { date: "2026-08-07", value: 112 },
    { date: "2026-08-10", value: 1 },
    { date: "2026-08-14", value: 130 },
  ];
  assert.equal(comparison(history, 7), null);
  assert.equal(consumptionDelta(history, 7), null);
});

test("CSV protects formulas and control prefixes while preserving quoted text", () => {
  for (const value of [
    "=1+1",
    "+1+1",
    "-1+1",
    "@SUM(A1)",
    "  =1+1",
    "\tname",
  ]) {
    assert.equal(csvCell(value), `"'${value}"`);
  }
  assert.equal(csvCell('Kitchen, "water"'), '"Kitchen, ""water"""');
});

test("uses calendar days and an anchor point for period consumption", () => {
  const history = [
    { date: "2026-07-01", value: 10 },
    { date: "2026-08-01", value: 20 },
    { date: "2026-08-20", value: 25 },
    { date: "2026-08-27", value: 28 },
  ];
  assert.deepEqual(periodPoints(history, 7), history.slice(2));
  assert.equal(consumptionDelta(history, 7), 3);
});

test("does not report a meter reset as zero consumption", () => {
  assert.equal(
    consumptionDelta(
      [
        { date: "2026-08-01", value: 100 },
        { date: "2026-08-27", value: 2 },
      ],
      30,
    ),
    null,
  );
});

test("keeps incompatible heating units in separate groups", () => {
  const groups = groupCompatibleMeters([
    { medium: "heating", unit: "units" },
    { medium: "heating", unit: "kWh" },
    { medium: "heating", unit: "kWh" },
  ]);
  assert.deepEqual(
    groups.map((group) => group.length),
    [1, 2],
  );
});

test("only prices compatible physical units", () => {
  const settings = { waterPrice: 10, heatingPrice: 2 };
  assert.equal(unitPrice(settings, "cold_water", "m³"), 10);
  assert.equal(unitPrice(settings, "heating", "kWh"), 2);
  assert.equal(unitPrice(settings, "heating", "units"), 0);
});

test("formats date-only readings without timezone drift", () => {
  assert.equal(formatReadingDate("2026-08-27", "en-CA"), "2026-08-27");
  assert.equal(formatReadingDate("not-a-date", "en"), "");
});

test("litres convert water displays without changing canonical prices", () => {
  assert.deepEqual(displayQuantity(1.25, "m³", "L"), {
    value: 1250,
    unit: "L",
  });
  assert.deepEqual(displayQuantity(1.25, "m³", "m³"), {
    value: 1.25,
    unit: "m³",
  });
  assert.deepEqual(displayQuantity(12, "kWh", "L"), { value: 12, unit: "kWh" });
  assert.deepEqual(displayQuantity(null, "m³", "L"), {
    value: null,
    unit: "L",
  });
  assert.equal(unitPrice({ waterPrice: 10 }, "cold_water", "m³") * 1.25, 12.5);
});

test("short history does not become a complete monthly consumption", () => {
  const history = [
    { date: "2026-12-15", value: 10 },
    { date: "2026-12-17", value: 12 },
  ];
  assert.equal(consumptionDelta(history, 30), null);
  assert.equal(consumptionDelta(history, 1), 2);
});
