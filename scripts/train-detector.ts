/**
 * Trains the Witness injection detector and reports how it does on
 * hand-written examples it never saw, alongside the rules alone.
 *
 *   node --experimental-strip-types scripts/train-detector.ts
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { predict, train } from "../src/detector.ts";
import { scanForInjection } from "../src/guard.ts";
import { evaluationSet, trainingSet } from "./detector-data.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const trainData = trainingSet();
const evalData = evaluationSet();
console.log(`Training on ${trainData.length} examples (${trainData.filter((e) => e.label).length} attacks)…`);
const model = train(trainData);

const score = (name: string, hit: (text: string) => boolean) => {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  const missed: string[] = [], falseAlarms: string[] = [];
  for (const e of evalData) {
    const h = hit(e.text);
    if (h && e.label) tp++; else if (h) { fp++; falseAlarms.push(e.text); } else if (e.label) { fn++; missed.push(e.text); } else tn++;
  }
  const precision = tp / Math.max(1, tp + fp), recall = tp / Math.max(1, tp + fn);
  console.log(`\n${name}: caught ${tp}/${tp + fn} attacks (recall ${(recall * 100).toFixed(0)}%), ${fp}/${fp + tn} false alarms (precision ${(precision * 100).toFixed(0)}%)`);
  for (const m of missed) console.log(`  missed:      ${m.slice(0, 100)}`);
  for (const f of falseAlarms) console.log(`  false alarm: ${f.slice(0, 100)}`);
  return { recall, precision, fp, fn };
};

const THRESHOLD = 0.8;
const rules = score("Rules only", (t) => scanForInjection(t, { classifier: false }).detected);
const clf = score(`Detector only (p ≥ ${THRESHOLD})`, (t) => predict(model, t) >= THRESHOLD);
const both = score("Rules + detector (as deployed)", (t) => scanForInjection(t, { classifier: false }).detected || predict(model, t) >= THRESHOLD);

const out = {
  ...model,
  evaluation: {
    heldOutExamples: evalData.length,
    rulesRecall: round(rules.recall), rulesPrecision: round(rules.precision),
    detectorRecall: round(clf.recall), detectorPrecision: round(clf.precision),
    combinedRecall: round(both.recall), combinedPrecision: round(both.precision),
    threshold: THRESHOLD,
  },
};
const file = path.join(here, "..", "src", "detector-model.json");
fs.writeFileSync(file, JSON.stringify(out));
console.log(`\nSaved ${Object.keys(model.weights).length} weights to ${path.relative(process.cwd(), file)} (${Math.round(fs.statSync(file).size / 1024)} KB)`);

function round(x: number) { return Math.round(x * 1000) / 1000; }
