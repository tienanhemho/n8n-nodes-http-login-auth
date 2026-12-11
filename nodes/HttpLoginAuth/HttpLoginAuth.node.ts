import {
	ICredentialDataDecryptedObject,
	IDataObject,
	IExecuteFunctions,
	IHttpRequestMethods,
	IHttpRequestOptions,
	INodeExecutionData,
	INodeType,
	INodeTypeDescription,
	NodeOperationError,
} from 'n8n-workflow';
import { HttpLoginAuthApi } from '../../credentials/HttpLoginAuthApi.credentials';
import { IAuthPayload, parseJsonObjectField } from '../../credentials/httpLoginAuth.helpers';

export class HttpLoginAuth implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'HTTP Login Auth',
		name: 'httpLoginAuth',
		group: ['transform'],
		version: 1,
		subtitle: '={{$parameter["operation"]}}',
		description:
			'Send authenticated HTTP requests or retrieve Bearer/Cookie auth headers using HTTP Login Auth API credentials',
		defaults: {
			name: 'HTTP Login Auth',
		},
		inputs: ['main'],
		outputs: ['main'],
		credentials: [
			{
				name: 'httpLoginAuthApi',
				required: true,
			},
		],
		properties: [
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				options: [
					{
						name: 'Get Auth Credentials',
						value: 'getAuth',
						description: 'Log in and output resolved auth headers (Bearer/Cookie/CSRF) and query params',
						action: 'Get auth headers and tokens',
					},
					{
						name: 'Make Authenticated Request',
						value: 'request',
						description: 'Perform an HTTP request authenticated via HTTP Login Auth API',
						action: 'Make an authenticated HTTP request',
					},
				],
				default: 'getAuth',
			},
			// --- Get Auth options ---
			{
				displayName: 'Force Fresh Login',
				name: 'forceRefresh',
				type: 'boolean',
				default: true,
				displayOptions: {
					show: {
						operation: ['getAuth'],
					},
				},
				description:
					'Whether to always call the Login Endpoint to obtain fresh headers/cookies instead of reusing cached ones',
			},
			// --- Authenticated Request options ---
			{
				displayName: 'Method',
				name: 'method',
				type: 'options',
				options: [
					{ name: 'DELETE', value: 'DELETE' },
					{ name: 'GET', value: 'GET' },
					{ name: 'HEAD', value: 'HEAD' },
					{ name: 'PATCH', value: 'PATCH' },
					{ name: 'POST', value: 'POST' },
					{ name: 'PUT', value: 'PUT' },
				],
				default: 'GET',
				displayOptions: {
					show: {
						operation: ['request'],
					},
				},
				description: 'HTTP method for the request',
			},
			{
				displayName: 'URL',
				name: 'url',
				type: 'string',
				default: '',
				placeholder: 'https://example.com/api/resource',
				required: true,
				displayOptions: {
					show: {
						operation: ['request'],
					},
				},
				description: 'Target URL to call with the authenticated session',
			},
			{
				displayName: 'Query Parameters (JSON)',
				name: 'qs',
				type: 'json',
				default: '{}',
				displayOptions: {
					show: {
						operation: ['request'],
					},
				},
				description: 'Optional query parameters as a JSON object',
			},
			{
				displayName: 'Headers (JSON)',
				name: 'headers',
				type: 'json',
				default: '{}',
				displayOptions: {
					show: {
						operation: ['request'],
					},
				},
				description: 'Optional extra headers as a JSON object',
			},
			{
				displayName: 'Body (JSON)',
				name: 'body',
				type: 'json',
				default: '{}',
				displayOptions: {
					show: {
						operation: ['request'],
						method: ['POST', 'PUT', 'PATCH', 'DELETE'],
					},
				},
				description: 'Optional JSON body to send with the request',
			},
			{
				displayName: 'Return Full Response',
				name: 'returnFullResponse',
				type: 'boolean',
				default: false,
				displayOptions: {
					show: {
						operation: ['request'],
					},
				},
				description: 'Whether to include statusCode and response headers in the output',
			},
		],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const items = this.getInputData();
		const returnData: INodeExecutionData[] = [];

		for (let i = 0; i < items.length; i++) {
			try {
				const operation = this.getNodeParameter('operation', i) as string;

				if (operation === 'getAuth') {
					const forceRefresh = this.getNodeParameter('forceRefresh', i, true) as boolean;
					const credentials = (await this.getCredentials(
						'httpLoginAuthApi',
					)) as ICredentialDataDecryptedObject;

					let payload: IAuthPayload | undefined;
					if (!forceRefresh && typeof credentials.authPayload === 'string' && credentials.authPayload) {
						try {
							const cached = JSON.parse(credentials.authPayload) as IAuthPayload;
							const notExpired = !cached.expiresAt || cached.expiresAt > Date.now();
							if (notExpired) {
								payload = cached;
							}
						} catch {
							payload = undefined;
						}
					}

					if (!payload) {
						const credInstance = new HttpLoginAuthApi();
						const preResult = await credInstance.preAuthentication.call(
							{ helpers: this.helpers },
							credentials,
						);
						payload = JSON.parse(preResult.authPayload as string) as IAuthPayload;
					}

					returnData.push({
						json: {
							headers: (payload.headers || {}) as IDataObject,
							qs: (payload.qs || {}) as IDataObject,
							expiresAt: payload.expiresAt ?? null,
							authenticatedAt: new Date().toISOString(),
						},
						pairedItem: { item: i },
					});
				} else {
					const method = this.getNodeParameter('method', i) as IHttpRequestMethods;
					const url = this.getNodeParameter('url', i) as string;
					const qsRaw = this.getNodeParameter('qs', i, '{}');
					const headersRaw = this.getNodeParameter('headers', i, '{}');
					const returnFullResponse = this.getNodeParameter('returnFullResponse', i, false) as boolean;

					const qs = parseJsonObjectField(qsRaw, 'Query Parameters');
					const headers = parseJsonObjectField(headersRaw, 'Headers');

					const options: IHttpRequestOptions = {
						method,
						url,
						headers,
						qs,
						returnFullResponse,
						json: true,
					};

					if (method !== 'GET' && method !== 'HEAD') {
						const bodyRaw = this.getNodeParameter('body', i, '{}');
						const body = parseJsonObjectField(bodyRaw, 'Body');
						if (Object.keys(body).length > 0) {
							options.body = body;
						}
					}

					const response = await this.helpers.httpRequestWithAuthentication.call(
						this,
						'httpLoginAuthApi',
						options,
					);

					returnData.push({
						json:
							response && typeof response === 'object' && !Array.isArray(response)
								? (response as IDataObject)
								: { data: response as IDataObject },
						pairedItem: { item: i },
					});
				}
			} catch (error) {
				if (this.continueOnFail()) {
					returnData.push({
						json: {
							error: (error as Error).message,
						},
						pairedItem: { item: i },
					});
					continue;
				}
				if (error instanceof NodeOperationError) {
					throw error;
				}
				throw new NodeOperationError(this.getNode(), error as Error, { itemIndex: i });
			}
		}

		return [returnData];
	}
}
