import { ApplicationError } from 'n8n-workflow';
import type { IDataObject } from 'n8n-workflow';

export interface IAuthPayload {
	headers?: Record<string, string>;
	qs?: Record<string, string>;
	expiresAt?: number;
}

export interface ITemplateVars {
	username?: string;
	password?: string;
	secretToken?: string;
	csrfToken?: string;
}

export function getValueByPath(source: unknown, path: string): unknown {
	if (!path) {
		return source;
	}
	const keys = path
		.split('.')
		.map((key) => key.trim())
		.filter(Boolean);

	let current: unknown = source;
	for (const key of keys) {
		if (current === null || current === undefined || typeof current !== 'object') {
			return undefined;
		}
		current = (current as Record<string, unknown>)[key];
	}
	return current;
}

export function interpolateString(input: string, vars: ITemplateVars): string {
	return input.replace(/\{\{\s*(username|password|secretToken|csrfToken)\s*\}\}/g, (match, key) => {
		const value = vars[key as keyof ITemplateVars];
		return value !== undefined ? value : match;
	});
}

export function interpolateDeep(value: unknown, vars: ITemplateVars): unknown {
	if (typeof value === 'string') {
		return interpolateString(value, vars);
	}
	if (Array.isArray(value)) {
		return value.map((item) => interpolateDeep(item, vars));
	}
	if (value && typeof value === 'object') {
		const result: IDataObject = {};
		for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
			result[interpolateString(k, vars)] = interpolateDeep(v, vars) as IDataObject;
		}
		return result;
	}
	return value;
}

export function parseJsonObjectField(raw: unknown, fieldName: string): IDataObject {
	if (!raw) {
		return {};
	}
	if (typeof raw === 'object' && !Array.isArray(raw)) {
		return raw as IDataObject;
	}
	if (typeof raw === 'string') {
		const trimmed = raw.trim();
		if (!trimmed) {
			return {};
		}
		try {
			const parsed = JSON.parse(trimmed);
			if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
				return parsed as IDataObject;
			}
			throw new ApplicationError(`${fieldName} must be a JSON object`, {
				level: 'warning',
			});
		} catch (error) {
			if (error instanceof ApplicationError) {
				throw error;
			}
			throw new ApplicationError(`Invalid JSON in ${fieldName}: ${(error as Error).message}`, {
				level: 'warning',
			});
		}
	}
	return {};
}

export function parseResponseBody(body: unknown): unknown {
	if (typeof body !== 'string') {
		return body;
	}
	const trimmed = body.trim();
	if (!trimmed) {
		return '';
	}
	try {
		return JSON.parse(trimmed);
	} catch {
		return trimmed;
	}
}

export function findHeaderCaseInsensitive(
	headers: Record<string, string | string[] | undefined>,
	targetName: string,
): string | undefined {
	const target = targetName.trim().toLowerCase();
	if (!target) return undefined;
	const matchedKey = Object.keys(headers).find((key) => key.toLowerCase() === target);
	if (!matchedKey) return undefined;
	const value = headers[matchedKey];
	if (Array.isArray(value)) {
		return value[0];
	}
	return value;
}

export function extractByRegex(input: string, pattern: string): string | undefined {
	if (!pattern) return undefined;
	let regex: RegExp;
	try {
		regex = new RegExp(pattern);
	} catch (error) {
		throw new ApplicationError(`Invalid regex pattern "${pattern}": ${(error as Error).message}`, {
			level: 'warning',
		});
	}
	const match = regex.exec(input);
	if (!match) return undefined;
	// Prefer first capturing group if present, else full match
	return (match[1] ?? match[0])?.trim();
}

export function mergeSetCookieHeaders(
	cookieMap: Map<string, string>,
	rawSetCookie: string | string[] | undefined,
): Map<string, string> {
	const list = Array.isArray(rawSetCookie) ? rawSetCookie : rawSetCookie ? [rawSetCookie] : [];

	for (const headerLine of list) {
		if (!headerLine) continue;
		const parts = headerLine.split(';').map((part) => part.trim());
		const nameValue = parts[0];
		if (!nameValue) continue;
		const eqIndex = nameValue.indexOf('=');
		if (eqIndex <= 0) continue;

		const name = nameValue.slice(0, eqIndex).trim();
		const value = nameValue.slice(eqIndex + 1).trim();

		// Check if cookie is being explicitly deleted (Max-Age=0 or Expires in the past)
		let isDeleted = false;
		for (const attr of parts.slice(1)) {
			const lower = attr.toLowerCase();
			if (lower.startsWith('max-age=')) {
				const maxAge = Number(lower.slice('max-age='.length));
				if (Number.isFinite(maxAge) && maxAge <= 0) {
					isDeleted = true;
				}
			} else if (lower.startsWith('expires=')) {
				const expDate = Date.parse(attr.slice('expires='.length));
				if (Number.isFinite(expDate) && expDate <= Date.now()) {
					isDeleted = true;
				}
			}
		}

		if (isDeleted || value === '' || value.toLowerCase() === 'deleted') {
			cookieMap.delete(name);
		} else {
			cookieMap.set(name, value);
		}
	}

	return cookieMap;
}

export function serializeCookieMap(cookieMap: Map<string, string>, allowlistRaw?: string): string {
	const allowlist = allowlistRaw
		? new Set(
				allowlistRaw
					.split(',')
					.map((item) => item.trim())
					.filter(Boolean),
			)
		: undefined;

	const pairs: string[] = [];
	for (const [name, value] of cookieMap.entries()) {
		if (allowlist && allowlist.size > 0 && !allowlist.has(name)) {
			continue;
		}
		pairs.push(`${name}=${value}`);
	}
	return pairs.join('; ');
}

export function getCookieFromMap(
	cookieMap: Map<string, string>,
	cookieName: string,
	urlDecode = true,
): string | undefined {
	const trimmedName = cookieName.trim();
	if (!trimmedName) return undefined;

	let value = cookieMap.get(trimmedName);
	if (value === undefined) {
		const lower = trimmedName.toLowerCase();
		for (const [k, v] of cookieMap.entries()) {
			if (k.toLowerCase() === lower) {
				value = v;
				break;
			}
		}
	}
	if (value === undefined) return undefined;

	if (urlDecode) {
		try {
			return decodeURIComponent(value);
		} catch {
			return value;
		}
	}
	return value;
}

export function formatHeaderValue(token: string, prefix: string): string {
	const trimmedToken = token.trim();
	const trimmedPrefix = prefix.trim();
	if (!trimmedPrefix) {
		return trimmedToken;
	}
	if (trimmedToken.toLowerCase().startsWith(`${trimmedPrefix.toLowerCase()} `)) {
		return trimmedToken;
	}
	return `${trimmedPrefix} ${trimmedToken}`;
}

export function extractJwtExpMs(token: string): number | undefined {
	const cleaned = token.includes(' ') ? token.split(' ').pop() || token : token;
	const parts = cleaned.split('.');
	if (parts.length !== 3) {
		return undefined;
	}
	try {
		const payloadB64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
		const padded = payloadB64.padEnd(payloadB64.length + ((4 - (payloadB64.length % 4)) % 4), '=');
		const json = Buffer.from(padded, 'base64').toString('utf8');
		const payload = JSON.parse(json) as { exp?: unknown };
		if (typeof payload.exp === 'number' && Number.isFinite(payload.exp) && payload.exp > 0) {
			return payload.exp * 1000;
		}
	} catch {
		return undefined;
	}
	return undefined;
}

export interface IComputeExpiryOptions {
	strategy: string;
	token?: string;
	responseBody?: unknown;
	expiresInPath?: string;
	fixedTtlSeconds?: number;
	refreshBufferSeconds?: number;
	nowMs?: number;
}

export function computeExpiresAtMs(options: IComputeExpiryOptions): number | undefined {
	const {
		strategy,
		token,
		responseBody,
		expiresInPath,
		fixedTtlSeconds,
		refreshBufferSeconds = 60,
		nowMs = Date.now(),
	} = options;

	if (!strategy || strategy === 'none') {
		return undefined;
	}

	let rawExpiresAt: number | undefined;

	if (strategy === 'jwt' && token) {
		rawExpiresAt = extractJwtExpMs(token);
	} else if (strategy === 'responseField' && expiresInPath) {
		const val = getValueByPath(responseBody, expiresInPath);
		const seconds = typeof val === 'number' ? val : Number(val);
		if (Number.isFinite(seconds) && seconds > 0) {
			rawExpiresAt = nowMs + seconds * 1000;
		}
	} else if (strategy === 'fixedTtl') {
		const seconds = Number(fixedTtlSeconds);
		if (Number.isFinite(seconds) && seconds > 0) {
			rawExpiresAt = nowMs + seconds * 1000;
		}
	}

	if (rawExpiresAt === undefined) {
		return undefined;
	}

	const bufferMs = Math.max(0, Number(refreshBufferSeconds) || 0) * 1000;
	// Ensure buffer doesn't immediately invalidate a very short-lived token
	const effectiveExpiry = rawExpiresAt - bufferMs;
	return effectiveExpiry > nowMs ? effectiveExpiry : rawExpiresAt;
}

export function truncateSnippet(body: unknown, maxLen = 250): string {
	if (body === undefined || body === null) return '';
	const text = typeof body === 'string' ? body : JSON.stringify(body);
	if (text.length <= maxLen) return text;
	return `${text.slice(0, maxLen)}...`;
}
