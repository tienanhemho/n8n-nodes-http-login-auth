import { ApplicationError } from 'n8n-workflow';
import type {
	IAuthenticate,
	ICredentialType,
	INodeProperties,
	IHttpRequestOptions,
	IHttpRequestMethods,
	ICredentialTestRequest,
	IHttpRequestHelper,
	ICredentialDataDecryptedObject,
	IDataObject,
} from 'n8n-workflow';
import {
	computeExpiresAtMs,
	extractByRegex,
	findHeaderCaseInsensitive,
	formatHeaderValue,
	getCookieFromMap,
	getValueByPath,
	IAuthPayload,
	interpolateDeep,
	interpolateString,
	ITemplateVars,
	mergeSetCookieHeaders,
	parseJsonObjectField,
	parseResponseBody,
	serializeCookieMap,
	truncateSnippet,
} from './httpLoginAuth.helpers';

const MAX_REDIRECTS = 5;
const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);

export class HttpLoginAuthApi implements ICredentialType {
	name = 'httpLoginAuthApi';
	displayName = 'HTTP Login Auth API';
	httpRequestNode = {
		name: 'HTTP Login Auth',
		docsUrl: 'https://github.com/tienanhemho/n8n-nodes-http-login-auth',
		apiBaseUrlPlaceholder: 'https://example.com/api/',
	};
	properties: INodeProperties[] = [
		{
			displayName: 'Auth Payload (Internal)',
			name: 'authPayload',
			type: 'hidden',
			typeOptions: {
				expirable: true,
			},
			default: '',
			ignoreValidationDuringExecution: true,
			description: 'Serialized headers and query parameters populated automatically after login',
		},
		{
			displayName: 'Expires At (Internal)',
			name: 'n8n_expires_at',
			type: 'hidden',
			typeOptions: {
				expirable: true,
			},
			default: '',
			ignoreValidationDuringExecution: true,
			description: 'Expiration timestamp in milliseconds set automatically after login',
		},
		{
			displayName: 'Auth Type',
			name: 'authType',
			type: 'options',
			options: [
				{
					name: 'Bearer / Token',
					value: 'bearer',
					description: 'Extract token from login response and attach to a header or query parameter',
				},
				{
					name: 'Cookie',
					value: 'cookie',
					description: 'Extract Set-Cookie from login response and attach as a Cookie header',
				},
				{
					name: 'Cookie + CSRF Token',
					value: 'cookieCsrf',
					description: 'Attach both Cookie header and a CSRF/XSRF token header',
				},
			],
			default: 'bearer',
			description: 'How the login response should be attached to subsequent HTTP requests',
		},
		// --- Secret Variables (Masked) ---
		{
			displayName: 'Username (Optional Secret Variable)',
			name: 'username',
			type: 'string',
			default: '',
			placeholder: 'admin@example.com',
			description:
				'Optional value referenced as {{username}} in Login Body, Headers, or Endpoint (and used for Login Basic Auth)',
		},
		{
			displayName: 'Password (Optional Secret Variable)',
			name: 'password',
			type: 'string',
			typeOptions: {
				password: true,
			},
			default: '',
			description:
				'Optional masked secret referenced as {{password}} in Login Body or Headers (and used for Login Basic Auth)',
		},
		{
			displayName: 'Extra Secret Token (Optional)',
			name: 'secretToken',
			type: 'string',
			typeOptions: {
				password: true,
			},
			default: '',
			description:
				'Optional masked secret referenced as {{secretToken}} in Login Body, Headers, or Endpoint (e.g. client_secret or API key)',
		},
		// --- Pre-Login Step (2-step login) ---
		{
			displayName: 'Enable Pre-Login Step',
			name: 'enablePreLogin',
			type: 'boolean',
			default: false,
			description:
				'Whether to call a GET endpoint before logging in (e.g. /sanctum/csrf-cookie or /login page) to collect initial cookies and/or a CSRF token',
		},
		{
			displayName: 'Pre-Login Endpoint',
			name: 'preLoginEndpoint',
			type: 'string',
			default: '',
			placeholder: 'https://example.com/sanctum/csrf-cookie',
			required: true,
			displayOptions: {
				show: {
					enablePreLogin: [true],
				},
			},
			description: 'URL to GET before calling the Login Endpoint',
		},
		{
			displayName: 'Pre-Login CSRF Source',
			name: 'preLoginCsrfSource',
			type: 'options',
			options: [
				{
					name: 'None (Cookies Only)',
					value: 'none',
				},
				{
					name: 'Cookie',
					value: 'cookie',
				},
				{
					name: 'Response Body (JSON Path)',
					value: 'bodyJson',
				},
				{
					name: 'Response Body (Regex)',
					value: 'bodyRegex',
				},
				{
					name: 'Response Header',
					value: 'header',
				},
			],
			default: 'cookie',
			displayOptions: {
				show: {
					enablePreLogin: [true],
				},
			},
			description: 'Where to extract {{csrfToken}} from the Pre-Login response',
		},
		{
			displayName: 'Pre-Login CSRF Key / Path / Regex',
			name: 'preLoginCsrfKey',
			// eslint-disable-next-line n8n-nodes-base/cred-class-field-type-options-password-missing
			type: 'string',
			default: 'XSRF-TOKEN',
			placeholder: 'XSRF-TOKEN or name="_token" value="([^"]+)"',
			displayOptions: {
				show: {
					enablePreLogin: [true],
					preLoginCsrfSource: ['cookie', 'header', 'bodyJson', 'bodyRegex'],
				},
			},
			description:
				'Cookie name, header name, JSON dot-path, or regex (group 1) to extract {{csrfToken}}',
		},
		{
			displayName: 'URL-Decode Pre-Login CSRF Cookie',
			name: 'preLoginCsrfUrlDecode',
			type: 'boolean',
			default: true,
			displayOptions: {
				show: {
					enablePreLogin: [true],
					preLoginCsrfSource: ['cookie'],
				},
			},
			description: 'Whether to decodeURIComponent the CSRF cookie value (required by Laravel/Sanctum)',
		},
		// --- Main Login Request ---
		{
			displayName: 'Login Endpoint',
			name: 'loginEndpoint',
			type: 'string',
			default: '',
			placeholder: 'https://example.com/api/login',
			required: true,
			description:
				'URL to call for logging in (supports {{username}}, {{secretToken}}, {{csrfToken}} placeholders)',
		},
		{
			displayName: 'Login HTTP Method',
			name: 'loginMethod',
			type: 'options',
			options: [
				{
					name: 'GET',
					value: 'GET',
				},
				{
					name: 'POST',
					value: 'POST',
				},
				{
					name: 'PUT',
					value: 'PUT',
				},
			],
			default: 'POST',
			description: 'HTTP method used for the login request',
		},
		{
			displayName: 'Use Basic Auth for Login Request',
			name: 'loginBasicAuth',
			type: 'boolean',
			default: false,
			description:
				'Whether to attach an Authorization: Basic header using Username & Password when calling Login Endpoint (useful for OAuth2 client_credentials)',
		},
		{
			displayName: 'Body Content Type',
			name: 'bodyContentType',
			type: 'options',
			options: [
				{
					name: 'Form URL Encoded',
					value: 'formUrlEncoded',
				},
				{
					name: 'JSON',
					value: 'json',
				},
			],
			default: 'json',
			displayOptions: {
				hide: {
					loginMethod: ['GET'],
				},
			},
			description: 'The content type of the body to send with the login request',
		},
		{
			displayName: 'Login Body',
			name: 'jsonBody',
			type: 'json',
			default: '{}',
			placeholder: '{"username": "{{username}}", "password": "{{password}}"}',
			required: true,
			displayOptions: {
				hide: {
					loginMethod: ['GET'],
				},
			},
			description:
				'JSON object body to send with the login request. Supports {{username}}, {{password}}, {{secretToken}}, and {{csrfToken}} placeholders.',
		},
		{
			displayName: 'Login Headers',
			name: 'headers',
			type: 'json',
			default: '{}',
			placeholder: '{"Accept": "application/json", "X-XSRF-TOKEN": "{{csrfToken}}"}',
			description:
				'Additional headers to send with the login request. Supports {{username}}, {{password}}, {{secretToken}}, and {{csrfToken}} placeholders.',
		},
		{
			displayName: 'Follow Redirects (Collect Cookies)',
			name: 'followRedirects',
			type: 'boolean',
			default: false,
			description:
				'Whether to follow 301/302/303/307/308 redirects during login while collecting Set-Cookie headers across every hop',
		},
		// --- Bearer / Token Options ---
		{
			displayName: 'Token Source',
			name: 'tokenSource',
			type: 'options',
			options: [
				{
					name: 'Response Body (JSON Path)',
					value: 'body',
				},
				{
					name: 'Response Body (Regex)',
					value: 'bodyRegex',
				},
				{
					name: 'Response Header',
					value: 'header',
				},
			],
			default: 'body',
			displayOptions: {
				show: {
					authType: ['bearer'],
				},
			},
			description: 'Where to extract the token from in the login response',
		},
		{
			displayName: 'Token JSON Path',
			name: 'tokenPath',
			// eslint-disable-next-line n8n-nodes-base/cred-class-field-type-options-password-missing
			type: 'string',
			default: 'access_token',
			placeholder: 'data.access_token',
			displayOptions: {
				show: {
					authType: ['bearer'],
					tokenSource: ['body'],
				},
			},
			description:
				'Dot-separated path to the token in the JSON response body (e.g. access_token or data.token). Leave empty if the response body itself is the raw token string.',
		},
		{
			displayName: 'Token Regex Pattern',
			name: 'tokenRegex',
			// eslint-disable-next-line n8n-nodes-base/cred-class-field-type-options-password-missing
			type: 'string',
			default: '',
			placeholder: 'token=([A-Za-z0-9._-]+)',
			displayOptions: {
				show: {
					authType: ['bearer'],
					tokenSource: ['bodyRegex'],
				},
			},
			description: 'Regular expression to extract the token from the response body (uses group 1 if present)',
		},
		{
			displayName: 'Token Response Header',
			name: 'tokenResponseHeader',
			// eslint-disable-next-line n8n-nodes-base/cred-class-field-type-options-password-missing
			type: 'string',
			default: 'authorization',
			placeholder: 'x-auth-token',
			displayOptions: {
				show: {
					authType: ['bearer'],
					tokenSource: ['header'],
				},
			},
			description: 'Name of the login response header containing the token (case-insensitive)',
		},
		{
			displayName: 'Send Token In',
			name: 'sendTokenIn',
			type: 'options',
			options: [
				{
					name: 'Header',
					value: 'header',
				},
				{
					name: 'Query Parameter',
					value: 'query',
				},
			],
			default: 'header',
			displayOptions: {
				show: {
					authType: ['bearer'],
				},
			},
			description: 'Whether to attach the extracted token as an HTTP header or query parameter',
		},
		{
			displayName: 'Auth Header Name',
			name: 'headerName',
			type: 'string',
			default: 'Authorization',
			placeholder: 'Authorization',
			displayOptions: {
				show: {
					authType: ['bearer'],
					sendTokenIn: ['header'],
				},
			},
			description: 'Name of the header to send on authenticated requests',
		},
		{
			displayName: 'Token Prefix',
			name: 'tokenPrefix',
			// eslint-disable-next-line n8n-nodes-base/cred-class-field-type-options-password-missing
			type: 'string',
			default: 'Bearer',
			placeholder: 'Bearer',
			displayOptions: {
				show: {
					authType: ['bearer'],
					sendTokenIn: ['header'],
				},
			},
			description: 'Prefix added before the token value (leave empty for no prefix)',
		},
		{
			displayName: 'Query Parameter Name',
			name: 'queryParamName',
			type: 'string',
			default: 'access_token',
			placeholder: 'access_token',
			displayOptions: {
				show: {
					authType: ['bearer'],
					sendTokenIn: ['query'],
				},
			},
			description: 'Query parameter name used to send the token on authenticated requests',
		},
		// --- Cookie & CSRF Options ---
		{
			displayName: 'Cookie Allowlist (Optional)',
			name: 'cookieAllowlist',
			type: 'string',
			default: '',
			placeholder: 'session_id, XSRF-TOKEN',
			displayOptions: {
				show: {
					authType: ['cookie', 'cookieCsrf'],
				},
			},
			description:
				'Comma-separated cookie names to keep. Leave empty to include all non-expired cookies.',
		},
		{
			displayName: 'CSRF Token Source',
			name: 'csrfSource',
			type: 'options',
			options: [
				{
					name: 'Extracted Cookie',
					value: 'cookie',
				},
				{
					name: 'Pre-Login CSRF Token',
					value: 'preLogin',
				},
				{
					name: 'Response Body (JSON Path)',
					value: 'bodyJson',
				},
				{
					name: 'Response Body (Regex)',
					value: 'bodyRegex',
				},
				{
					name: 'Response Header',
					value: 'header',
				},
			],
			default: 'cookie',
			displayOptions: {
				show: {
					authType: ['cookieCsrf'],
				},
			},
			description: 'Where to extract the CSRF token to attach alongside the Cookie header',
		},
		{
			displayName: 'CSRF Source Key / Path / Regex',
			name: 'csrfKey',
			// eslint-disable-next-line n8n-nodes-base/cred-class-field-type-options-password-missing
			type: 'string',
			default: 'XSRF-TOKEN',
			placeholder: 'XSRF-TOKEN or data.csrfToken',
			displayOptions: {
				show: {
					authType: ['cookieCsrf'],
					csrfSource: ['cookie', 'header', 'bodyJson', 'bodyRegex'],
				},
			},
			description: 'Cookie name, header name, JSON dot-path, or regex (group 1) for the CSRF token',
		},
		{
			displayName: 'URL-Decode CSRF Cookie',
			name: 'csrfUrlDecode',
			type: 'boolean',
			default: true,
			displayOptions: {
				show: {
					authType: ['cookieCsrf'],
					csrfSource: ['cookie'],
				},
			},
			description: 'Whether to decodeURIComponent the CSRF cookie value before sending as a header',
		},
		{
			displayName: 'CSRF Header Name',
			name: 'csrfHeaderName',
			type: 'string',
			default: 'X-XSRF-TOKEN',
			placeholder: 'X-XSRF-TOKEN',
			displayOptions: {
				show: {
					authType: ['cookieCsrf'],
				},
			},
			description: 'Header name used to send the CSRF token on authenticated requests',
		},
		// --- Extra Auth Headers ---
		{
			displayName: 'Extra Auth Headers from Response (JSON Map)',
			name: 'extraAuthHeadersMap',
			type: 'json',
			default: '{}',
			placeholder: '{"X-Tenant-Id": "data.tenantId"}',
			description:
				'Optional JSON object mapping header names to JSON dot-paths in the login response body to attach as additional headers',
		},
		// --- Expiration / TTL ---
		{
			displayName: 'Expiration Strategy',
			name: 'expirationStrategy',
			type: 'options',
			options: [
				{
					name: 'Auto-Detect JWT Exp',
					value: 'jwt',
					description: 'Decode JWT exp claim automatically (Bearer mode)',
				},
				{
					name: 'Fixed TTL (Seconds)',
					value: 'fixedTtl',
					description: 'Expire cached credentials after a fixed number of seconds',
				},
				{
					name: 'From Response Field (expires_in)',
					value: 'responseField',
					description: 'Read TTL in seconds from a JSON path in the login response body',
				},
				{
					name: 'None (Retry on 401 Only)',
					value: 'none',
					description: 'Rely on n8n default 401 refresh behavior',
				},
			],
			default: 'none',
			description: 'How to determine when cached auth credentials expire (sets n8n_expires_at)',
		},
		{
			displayName: 'Expires-In JSON Path',
			name: 'expiresInPath',
			type: 'string',
			default: 'expires_in',
			placeholder: 'data.expires_in',
			displayOptions: {
				show: {
					expirationStrategy: ['responseField'],
				},
			},
			description: 'JSON dot-path to the TTL (in seconds) returned by the login endpoint',
		},
		{
			displayName: 'Fixed TTL (Seconds)',
			name: 'fixedTtlSeconds',
			type: 'number',
			default: 3600,
			displayOptions: {
				show: {
					expirationStrategy: ['fixedTtl'],
				},
			},
			description: 'Number of seconds before the cached token/cookie is considered expired',
		},
		{
			displayName: 'Refresh Buffer (Seconds)',
			name: 'refreshBufferSeconds',
			type: 'number',
			default: 60,
			displayOptions: {
				show: {
					expirationStrategy: ['jwt', 'responseField', 'fixedTtl'],
				},
			},
			description: 'Refresh credentials this many seconds before the actual expiration time',
		},
		// --- SSL & Test ---
		{
			displayName: 'Ignore SSL Issues',
			name: 'skipSslCertificateValidation',
			type: 'boolean',
			default: false,
			description: 'Whether to allow login requests even if SSL/TLS certificate validation fails',
		},
		{
			displayName: 'Test Endpoint',
			name: 'testEndpoint',
			type: 'string',
			default: '',
			placeholder: 'https://example.com/api/me',
			description: 'Optional GET endpoint to verify whether authentication succeeds',
		},
	];

	async preAuthentication(this: IHttpRequestHelper, credentials: ICredentialDataDecryptedObject) {
		const authType = (credentials.authType as string) || 'bearer';
		const loginMethod = ((credentials.loginMethod as string) || 'POST') as IHttpRequestMethods;
		const bodyContentType = (credentials.bodyContentType as string) || 'json';
		const skipSsl = Boolean(credentials.skipSslCertificateValidation);
		const followRedirects = Boolean(credentials.followRedirects);

		const templateVars: ITemplateVars = {
			username: (credentials.username as string) || '',
			password: (credentials.password as string) || '',
			secretToken: (credentials.secretToken as string) || '',
			csrfToken: '',
		};

		const cookieMap = new Map<string, string>();

		// 1. Optional Pre-Login Step
		if (credentials.enablePreLogin) {
			const preLoginEndpoint = interpolateString(
				((credentials.preLoginEndpoint as string) || '').trim(),
				templateVars,
			);
			if (!preLoginEndpoint) {
				throw new ApplicationError('Pre-Login Endpoint is required when Enable Pre-Login Step is enabled', {
					level: 'warning',
				});
			}

			const preResp = await this.helpers.httpRequest({
				method: 'GET',
				url: preLoginEndpoint,
				returnFullResponse: true,
				disableFollowRedirect: true,
				ignoreHttpStatusErrors: true,
				skipSslCertificateValidation: skipSsl,
			});

			const preHeaders = (preResp.headers || {}) as Record<string, string | string[] | undefined>;
			mergeSetCookieHeaders(cookieMap, preHeaders['set-cookie']);

			const preCsrfSource = (credentials.preLoginCsrfSource as string) || 'none';
			const preCsrfKey = ((credentials.preLoginCsrfKey as string) || '').trim();
			let extractedPreCsrf: string | undefined;

			if (preCsrfSource === 'cookie') {
				extractedPreCsrf = getCookieFromMap(
					cookieMap,
					preCsrfKey,
					credentials.preLoginCsrfUrlDecode !== false,
				);
			} else if (preCsrfSource === 'header') {
				extractedPreCsrf = findHeaderCaseInsensitive(preHeaders, preCsrfKey);
			} else if (preCsrfSource === 'bodyJson') {
				const val = getValueByPath(parseResponseBody(preResp.body), preCsrfKey);
				extractedPreCsrf = val !== undefined && val !== null ? String(val).trim() : undefined;
			} else if (preCsrfSource === 'bodyRegex') {
				const rawText = typeof preResp.body === 'string' ? preResp.body : JSON.stringify(preResp.body ?? '');
				extractedPreCsrf = extractByRegex(rawText, preCsrfKey);
			}

			if (extractedPreCsrf) {
				templateVars.csrfToken = extractedPreCsrf;
			}
		}

		// 2. Parse & interpolate Login URL, Headers, Body
		const loginUrl = interpolateString(((credentials.loginEndpoint as string) || '').trim(), templateVars);
		const rawHeadersObj = parseJsonObjectField(credentials.headers, 'Login Headers');
		const rawBodyObj = parseJsonObjectField(credentials.jsonBody, 'Login Body');
		const interpolatedHeaders = interpolateDeep(rawHeadersObj, templateVars) as IDataObject;
		const interpolatedBody = interpolateDeep(rawBodyObj, templateVars) as IDataObject;

		const requestHeaders: IDataObject = {
			...interpolatedHeaders,
		};

		// Attach pre-login cookies if any and user didn't explicitly supply Cookie header
		if (cookieMap.size > 0) {
			const hasCookieHeader = Object.keys(requestHeaders).some((k) => k.toLowerCase() === 'cookie');
			if (!hasCookieHeader) {
				requestHeaders.Cookie = serializeCookieMap(cookieMap);
			}
		}

		// Optional Basic Auth on Login Request
		if (credentials.loginBasicAuth) {
			const hasAuthHeader = Object.keys(requestHeaders).some((k) => k.toLowerCase() === 'authorization');
			if (!hasAuthHeader) {
				const basicToken = Buffer.from(`${templateVars.username}:${templateVars.password}`, 'utf8').toString(
					'base64',
				);
				requestHeaders.Authorization = `Basic ${basicToken}`;
			}
		}

		const buildRequestOptions = (
			url: string,
			method: IHttpRequestMethods,
			headers: IDataObject,
			includeBody: boolean,
		): IHttpRequestOptions => {
			const opts: IHttpRequestOptions = {
				method,
				url,
				headers: { ...headers },
				returnFullResponse: true,
				disableFollowRedirect: true,
				ignoreHttpStatusErrors: true,
				skipSslCertificateValidation: skipSsl,
			};

			if (includeBody && method !== 'GET') {
				if (bodyContentType === 'json') {
					opts.body = interpolatedBody;
					opts.json = true;
				} else {
					const formParams = new URLSearchParams();
					for (const [key, value] of Object.entries(interpolatedBody)) {
						if (value !== undefined && value !== null) {
							formParams.append(key, String(value));
						}
					}
					const hasContentType = Object.keys(opts.headers!).some(
						(key) => key.toLowerCase() === 'content-type',
					);
					if (!hasContentType) {
						opts.headers!['Content-Type'] = 'application/x-www-form-urlencoded';
					}
					opts.body = formParams.toString();
					opts.json = false;
				}
			}
			return opts;
		};

		// 3. Execute Login Request (with optional redirect hop following)
		let currentUrl = loginUrl;
		let currentMethod: IHttpRequestMethods = loginMethod;
		let includeBody = true;
		let response = await this.helpers.httpRequest(
			buildRequestOptions(currentUrl, currentMethod, requestHeaders, includeBody),
		);

		let responseHeaders = (response.headers || {}) as Record<string, string | string[] | undefined>;
		mergeSetCookieHeaders(cookieMap, responseHeaders['set-cookie']);

		if (followRedirects) {
			for (let hop = 0; hop < MAX_REDIRECTS; hop++) {
				const statusCode = Number(response.statusCode);
				const location = findHeaderCaseInsensitive(responseHeaders, 'location');
				if (!REDIRECT_STATUS_CODES.has(statusCode) || !location) {
					break;
				}

				currentUrl = new URL(location, currentUrl).toString();
				if (statusCode === 301 || statusCode === 302 || statusCode === 303) {
					currentMethod = 'GET';
					includeBody = false;
				}

				const nextHeaders: IDataObject = { ...interpolatedHeaders };
				if (cookieMap.size > 0) {
					nextHeaders.Cookie = serializeCookieMap(cookieMap);
				}

				response = await this.helpers.httpRequest(
					buildRequestOptions(currentUrl, currentMethod, nextHeaders, includeBody),
				);
				responseHeaders = (response.headers || {}) as Record<string, string | string[] | undefined>;
				mergeSetCookieHeaders(cookieMap, responseHeaders['set-cookie']);
			}
		}

		const parsedResponseBody = parseResponseBody(response.body);
		const rawResponseText =
			typeof response.body === 'string' ? response.body : JSON.stringify(response.body ?? '');

		const authHeaders: Record<string, string> = {};
		const authQs: Record<string, string> = {};
		let extractedTokenForExpiry: string | undefined;

		// 4. Build Auth Payload according to Auth Type
		if (authType === 'cookie' || authType === 'cookieCsrf') {
			const cookieAllowlist = (credentials.cookieAllowlist as string) || '';
			const serializedCookies = serializeCookieMap(cookieMap, cookieAllowlist);

			if (!serializedCookies) {
				throw new ApplicationError(
					`No cookies returned from login endpoint (status ${response.statusCode}). Response snippet: ${truncateSnippet(response.body)}`,
					{
						level: 'warning',
						tags: {},
						extra: {},
					},
				);
			}

			authHeaders.Cookie = serializedCookies;

			if (authType === 'cookieCsrf') {
				const csrfSource = (credentials.csrfSource as string) || 'cookie';
				const csrfKey = ((credentials.csrfKey as string) || 'XSRF-TOKEN').trim();
				const csrfHeaderName = ((credentials.csrfHeaderName as string) || 'X-XSRF-TOKEN').trim();
				let csrfValue: string | undefined;

				if (csrfSource === 'preLogin') {
					csrfValue = templateVars.csrfToken || undefined;
				} else if (csrfSource === 'cookie') {
					csrfValue = getCookieFromMap(cookieMap, csrfKey, credentials.csrfUrlDecode !== false);
				} else if (csrfSource === 'header') {
					csrfValue = findHeaderCaseInsensitive(responseHeaders, csrfKey);
				} else if (csrfSource === 'bodyJson') {
					const val = getValueByPath(parsedResponseBody, csrfKey);
					csrfValue = val !== undefined && val !== null ? String(val).trim() : undefined;
				} else if (csrfSource === 'bodyRegex') {
					csrfValue = extractByRegex(rawResponseText, csrfKey);
				}

				if (!csrfValue) {
					throw new ApplicationError(
						`No CSRF token found (source: ${csrfSource}, key: "${csrfKey}", status: ${response.statusCode})`,
						{
							level: 'warning',
							tags: {},
							extra: {},
						},
					);
				}

				authHeaders[csrfHeaderName] = csrfValue;
			}
		} else {
			// Bearer / Token mode
			const tokenSource = (credentials.tokenSource as string) || 'body';
			let rawToken: unknown;

			if (tokenSource === 'header') {
				const targetHeader = (credentials.tokenResponseHeader as string) || 'authorization';
				rawToken = findHeaderCaseInsensitive(responseHeaders, targetHeader);
			} else if (tokenSource === 'bodyRegex') {
				const pattern = ((credentials.tokenRegex as string) || '').trim();
				rawToken = extractByRegex(rawResponseText, pattern);
			} else {
				const tokenPath = ((credentials.tokenPath as string) || '').trim();
				rawToken = getValueByPath(parsedResponseBody, tokenPath);
			}

			const token =
				typeof rawToken === 'string'
					? rawToken.trim()
					: typeof rawToken === 'number'
						? String(rawToken)
						: '';

			if (!token) {
				throw new ApplicationError(
					`No token found in login response (source: ${tokenSource}, status: ${response.statusCode}). Response snippet: ${truncateSnippet(response.body)}`,
					{
						level: 'warning',
						tags: {},
						extra: {},
					},
				);
			}

			extractedTokenForExpiry = token;
			const sendTokenIn = (credentials.sendTokenIn as string) || 'header';

			if (sendTokenIn === 'query') {
				const queryParamName = ((credentials.queryParamName as string) || 'access_token').trim();
				authQs[queryParamName] = token;
			} else {
				const headerName = ((credentials.headerName as string) || 'Authorization').trim();
				const tokenPrefix = (credentials.tokenPrefix as string) ?? 'Bearer';
				authHeaders[headerName] = formatHeaderValue(token, tokenPrefix);
			}
		}

		// 5. Optional Extra Auth Headers mapped from response body JSON paths
		const extraHeadersMap = parseJsonObjectField(
			credentials.extraAuthHeadersMap,
			'Extra Auth Headers',
		);
		for (const [hdrName, jsonPath] of Object.entries(extraHeadersMap)) {
			if (!hdrName || typeof jsonPath !== 'string') continue;
			const extracted = getValueByPath(parsedResponseBody, jsonPath);
			if (extracted !== undefined && extracted !== null && String(extracted).trim() !== '') {
				authHeaders[hdrName] = String(extracted).trim();
			}
		}

		// 6. Compute Expiration Timestamp (n8n_expires_at)
		const expiresAt = computeExpiresAtMs({
			strategy: (credentials.expirationStrategy as string) || 'none',
			token: extractedTokenForExpiry,
			responseBody: parsedResponseBody,
			expiresInPath: (credentials.expiresInPath as string) || 'expires_in',
			fixedTtlSeconds: Number(credentials.fixedTtlSeconds) || 0,
			refreshBufferSeconds: Number(credentials.refreshBufferSeconds) || 0,
		});

		const payload: IAuthPayload = {
			headers: authHeaders,
			qs: authQs,
			...(expiresAt !== undefined ? { expiresAt } : {}),
		};

		const result: IDataObject = {
			authPayload: JSON.stringify(payload),
		};

		if (expiresAt !== undefined) {
			result.n8n_expires_at = expiresAt;
		}

		return result;
	}

	// Own property with toJSON so n8n serializes `authenticate` into types/credentials.json
	// (required for Predefined Credential Type / has:authenticate dropdown in HTTP Request & Websockets Node)
	// while still executing as a custom async authenticate function on the backend.
	authenticate: IAuthenticate = Object.assign(
		async (
			credentials: ICredentialDataDecryptedObject,
			requestOptions: IHttpRequestOptions,
		): Promise<IHttpRequestOptions> => {
			const rawPayload = credentials.authPayload as string | undefined;
			if (!rawPayload) {
				return requestOptions;
			}

			let payload: IAuthPayload;
			try {
				payload = JSON.parse(rawPayload) as IAuthPayload;
			} catch {
				return requestOptions;
			}

			if (payload.headers && Object.keys(payload.headers).length > 0) {
				requestOptions.headers = {
					...(requestOptions.headers || {}),
					...payload.headers,
				};
			}

			if (payload.qs && Object.keys(payload.qs).length > 0) {
				requestOptions.qs = {
					...(requestOptions.qs || {}),
					...payload.qs,
				};
			}

			return requestOptions;
		},
		{
			toJSON() {
				return {
					type: 'generic',
					properties: {},
				};
			},
		},
	);

	test: ICredentialTestRequest = {
		request: {
			url: '={{$credentials.testEndpoint}}',
			method: 'GET',
			headers: {
				Accept: 'application/json',
			},
			disableFollowRedirect: true,
		},
		rules: [
			{
				type: 'responseCode',
				properties: {
					value: 302,
					message: 'Authentication failed (redirected)',
				},
			},
			{
				type: 'responseCode',
				properties: {
					value: 401,
					message: 'Unauthorized',
				},
			},
			{
				type: 'responseCode',
				properties: {
					value: 403,
					message: 'Forbidden',
				},
			},
			{
				type: 'responseCode',
				properties: {
					value: 404,
					message: 'Test endpoint not found',
				},
			},
		],
	};
}
