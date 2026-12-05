import { requireThat } from '../errors.js';

export const MAX_ORDINAL = 2 ** 31 - 1;
export const MAX_TIME = Date.UTC(9999, 11, 31, 23, 59, 59, 999);

export function exact(value, keys, field) {
  requireThat(value !== null && typeof value === 'object' && !Array.isArray(value),
    'invalid_shape', `${field} must be an object`);
  requireThat(Object.keys(value).length === keys.length &&
    keys.every((key) => Object.hasOwn(value, key)), 'invalid_shape',
  `${field} must contain exactly ${keys.join(', ')}`);
  return value;
}

export function id(value, field) {
  requireThat(typeof value === 'string' && /^[a-z][a-z0-9-]{0,47}$/.test(value),
    'invalid_id', `${field} must be a lowercase identifier`);
  return value;
}

export function integer(value, field, low, high) {
  requireThat(Number.isSafeInteger(value) && !Object.is(value, -0) &&
    value >= low && value <= high, 'invalid_integer', `${field} must be between ${low} and ${high}`);
  return value;
}

export function list(value, field, min, max) {
  requireThat(Array.isArray(value) && value.length >= min && value.length <= max,
    'invalid_list', `${field} must contain ${min} to ${max} elements`);
  return value;
}

export function hexDigest(value, field) {
  requireThat(typeof value === 'string' && /^[a-f0-9]{64}$/.test(value),
    'invalid_digest', `${field} must be a lowercase SHA-256 digest`);
  return value;
}

export function base64(value, field, length) {
  requireThat(typeof value === 'string' && value.length === 4 * Math.ceil(length / 3),
    'invalid_encoding', `${field} must be canonical base64`);
  const bytes = Buffer.from(value, 'base64');
  requireThat(bytes.length === length && bytes.toString('base64') === value,
    'invalid_encoding', `${field} must be canonical base64`);
  return bytes;
}
