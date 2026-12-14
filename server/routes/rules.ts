import { Router, type Response } from 'express';
import crypto from 'crypto';
import type { ComplianceRule, IrrelevantRule } from '../../src/types';
import { INITIAL_RULES, cloneDefault } from '../../src/lib/defaults';
import { isSafeRegexPattern } from '../../src/lib/complianceEngine';
import { getDb, saveDb } from '../db';
import { recalculateComplianceRules, recalculateIrrelevantRules } from '../ingestion';
import type { AuthenticatedRequest } from '../types';
import { requireAdmin, requireAuth } from '../middleware/auth';

export const rulesRouter = Router();
const router = rulesRouter;

// ----------------------------------------------------------------------------
// RULES & IRRELEVANT RULES CONTROLLERS
// ----------------------------------------------------------------------------

function validateRuleRegexIfNeeded(type: unknown, value: unknown): string | null {
  if (type === 'regex_match') {
    const valStr = typeof value === 'string' ? value.trim() : '';
    if (!valStr) {
      return 'Expressão regular não pode ser vazia para regras do tipo regex_match.';
    }
    if (!isSafeRegexPattern(valStr)) {
      return 'Expressão regular inválida, muito longa (>250 chars) ou suscetível a ReDoS (quantificadores aninhados).';
    }
  }
  return null;
}

router.get('/api/rules', requireAuth, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  res.json({ rules: db.rules });
});

router.post('/api/rules/restore-defaults', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  db.rules = cloneDefault(INITIAL_RULES).map((r) => ({ ...r, enabled: false }));
  recalculateComplianceRules(db);
  saveDb(db);
  res.json({ success: true, rules: db.rules });
});

router.post('/api/rules/update', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { id, enabled, value, name, description, type } = (req.body || {}) as Partial<ComplianceRule>;
  const db = await getDb();
  const rule = db.rules.find((r) => r.id === id);

  if (!rule) {
    return res.status(404).json({ error: 'Regra não encontrada' });
  }

  const nextType = type ?? rule.type;
  const nextValue = value !== undefined ? value : rule.value;
  const regexErr = validateRuleRegexIfNeeded(nextType, nextValue);
  if (regexErr) {
    return res.status(400).json({ error: regexErr });
  }

  if (enabled !== undefined) rule.enabled = Boolean(enabled);
  if (value !== undefined) rule.value = String(value);
  if (name !== undefined) rule.name = String(name);
  if (description !== undefined) rule.description = String(description);
  if (type !== undefined) rule.type = type;

  // Clear stale cached pre-parsed properties so rule recompiles cleanly
  delete rule._parsedInt;
  delete rule._parsedValues;
  delete rule._cachedRegex;

  recalculateComplianceRules(db);
  saveDb(db);
  res.json({ success: true, rule, rules: db.rules });
});

router.post('/api/rules/create', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { name, description, type, value, enabled } = (req.body || {}) as Partial<ComplianceRule>;
  if (!name || !type) {
    return res.status(400).json({ error: 'Nome e tipo da regra são obrigatórios' });
  }

  const regexErr = validateRuleRegexIfNeeded(type, value);
  if (regexErr) {
    return res.status(400).json({ error: regexErr });
  }

  const db = await getDb();
  const newRule: ComplianceRule = {
    id: 'rule_' + crypto.randomBytes(6).toString('hex'),
    name: String(name),
    description: String(description || ''),
    type,
    value: String(value || ''),
    enabled: enabled !== undefined ? Boolean(enabled) : true,
  };
  db.rules.push(newRule);
  recalculateComplianceRules(db);
  saveDb(db);
  res.json({ success: true, rule: newRule, rules: db.rules });
});

router.delete('/api/rules/:id', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { id } = req.params;
  const db = await getDb();
  db.rules = db.rules.filter((r) => r.id !== id);
  recalculateComplianceRules(db);
  saveDb(db);
  res.json({ success: true, rules: db.rules });
});

router.get('/api/irrelevant-rules', requireAuth, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  res.json({ irrelevantRules: db.irrelevantRules || [] });
});

router.post('/api/irrelevant-rules/update', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { id, enabled, value, name, description, type } = (req.body || {}) as Partial<IrrelevantRule>;
  const db = await getDb();
  if (!db.irrelevantRules) db.irrelevantRules = [];
  const rule = db.irrelevantRules.find((r) => r.id === id);

  if (!rule) {
    return res.status(404).json({ error: 'Regra de irrelevância não encontrada' });
  }

  const nextType = type ?? rule.type;
  const nextValue = value !== undefined ? value : rule.value;
  const regexErr = validateRuleRegexIfNeeded(nextType, nextValue);
  if (regexErr) {
    return res.status(400).json({ error: regexErr });
  }

  if (enabled !== undefined) rule.enabled = Boolean(enabled);
  if (value !== undefined) rule.value = String(value);
  if (name !== undefined) rule.name = String(name);
  if (description !== undefined) rule.description = String(description);
  if (type !== undefined) rule.type = type;

  recalculateIrrelevantRules(db);
  saveDb(db);
  res.json({ success: true, irrelevantRules: db.irrelevantRules });
});

router.post('/api/irrelevant-rules/create', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { name, description, type, value, enabled } = (req.body || {}) as Partial<IrrelevantRule>;
  if (!name || !type || !value) {
    return res.status(400).json({ error: 'Nome, tipo e valor da regra de irrelevância são obrigatórios' });
  }

  const regexErr = validateRuleRegexIfNeeded(type, value);
  if (regexErr) {
    return res.status(400).json({ error: regexErr });
  }

  const db = await getDb();
  if (!db.irrelevantRules) db.irrelevantRules = [];

  const newRule: IrrelevantRule = {
    id: 'irr_' + crypto.randomBytes(6).toString('hex'),
    name: String(name),
    description: String(description || ''),
    type,
    value: String(value),
    enabled: enabled !== undefined ? Boolean(enabled) : true,
  };
  db.irrelevantRules.push(newRule);
  recalculateIrrelevantRules(db);
  saveDb(db);
  res.json({ success: true, rule: newRule, irrelevantRules: db.irrelevantRules });
});

router.delete('/api/irrelevant-rules/:id', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { id } = req.params;
  const db = await getDb();
  if (!db.irrelevantRules) db.irrelevantRules = [];
  db.irrelevantRules = db.irrelevantRules.filter((r) => r.id !== id);
  recalculateIrrelevantRules(db);
  saveDb(db);
  res.json({ success: true });
});

