import { Address, assertIsAddress } from '@solana/addresses';
import { getBase58Encoder } from '@solana/codecs-strings';
import {
    createSignatureDictionary,
    fetchWithTimeout,
    generateCorrelationId,
    type RetryConfig,
    SignerErrorCode,
    SolanaSigner,
    throwSignerError,
} from '@solana/keychain-core';
import { SignatureBytes } from '@solana/keys';
import { SignableMessage, SignatureDictionary } from '@solana/signers';
import {
    getBase64EncodedWireTransaction,
    Transaction,
    TransactionWithinSizeLimit,
    TransactionWithLifetime,
} from '@solana/transactions';

import { createJwt } from './jwt.js';
import type {
    CreateTransactionRequest,
    CreateTransactionResponse,
    FireblocksSignerConfig,
    TransactionResponse,
    VaultAddressesResponse,
} from './types.js';
import { FireblocksTransactionStatus, TERMINAL_STATUSES } from './types.js';

// Re-export RetryConfig for compatibility
export type { RetryConfig };

const DEFAULT_API_BASE_URL = 'https://api.fireblocks.io';
const DEFAULT_ASSET_ID = 'SOL';
const DEFAULT_POLL_INTERVAL_MS = 1000;
const DEFAULT_MAX_POLL_ATTEMPTS = 60;

/**
 * Fireblocks-based signer for Solana transactions
 *
 * Uses Fireblocks Raw Message Signing to sign Solana transactions and messages.
 * Requires a Fireblocks account with a Solana vault account configured.
 *
 * Features:
 * - Automatic timeout (default 10s)
 * - Exponential backoff retry on failures
 * - Request correlation IDs for tracing
 * - Rate limiting with configurable delays
 *
 * @example
 * ```typescript
 * const signer = new FireblocksSigner({
 *     apiKey: 'your-api-key',
 *     privateKeyPem: '-----BEGIN PRIVATE KEY-----\n...',
 *     vaultAccountId: '0',
 * });
 * await signer.init();
 * ```
 */
export class FireblocksSigner<TAddress extends string = string> implements SolanaSigner<TAddress> {
    private _address: Address<TAddress> | null = null;
    private readonly apiKey: string;
    private readonly privateKeyPem: string;
    private readonly vaultAccountId: string;
    private readonly assetId: string;
    private readonly apiBaseUrl: string;
    private readonly pollIntervalMs: number;
    private readonly maxPollAttempts: number;
    private readonly requestDelayMs: number;
    private readonly timeoutMs: number;
    private readonly retryConfig: Partial<RetryConfig>;
    private readonly useProgramCall: boolean;
    private initialized = false;

    constructor(config: FireblocksSignerConfig) {
        if (!config.apiKey) {
            throwSignerError(SignerErrorCode.CONFIG_ERROR, {
                message: 'Missing required apiKey field',
            });
        }

        if (!config.privateKeyPem) {
            throwSignerError(SignerErrorCode.CONFIG_ERROR, {
                message: 'Missing required privateKeyPem field',
            });
        }

        if (!config.vaultAccountId) {
            throwSignerError(SignerErrorCode.CONFIG_ERROR, {
                message: 'Missing required vaultAccountId field',
            });
        }

        this.apiKey = config.apiKey;
        this.privateKeyPem = config.privateKeyPem;
        this.vaultAccountId = config.vaultAccountId;
        this.assetId = config.assetId ?? DEFAULT_ASSET_ID;
        this.apiBaseUrl = config.apiBaseUrl ?? DEFAULT_API_BASE_URL;
        this.pollIntervalMs = config.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
        this.maxPollAttempts = config.maxPollAttempts ?? DEFAULT_MAX_POLL_ATTEMPTS;
        this.requestDelayMs = config.requestDelayMs ?? 0;
        this.timeoutMs = config.timeoutMs ?? 10_000;
        this.retryConfig = config.retry ?? {};
        this.useProgramCall = config.useProgramCall ?? false;

        this.validateRequestDelayMs(this.requestDelayMs);
    }

    /**
     * Get the public key address of this signer
     * @throws {SignerError} If the signer has not been initialized
     */
    get address(): Address<TAddress> {
        if (!this._address) {
            throwSignerError(SignerErrorCode.SIGNER_NOT_INITIALIZED, {
                message: 'Signer not initialized. Call init() first.',
            });
        }
        return this._address;
    }

    /**
     * Initialize the signer by fetching the public key from Fireblocks
     */
    async init(): Promise<void> {
        if (this.initialized) {
            return;
        }

        const pubkey = await this.fetchPublicKey();
        this._address = pubkey as Address<TAddress>;
        this.initialized = true;
    }

    /**
     * Validate request delay ms
     */
    private validateRequestDelayMs(requestDelayMs: number): void {
        if (requestDelayMs < 0) {
            throwSignerError(SignerErrorCode.CONFIG_ERROR, {
                message: 'requestDelayMs must not be negative',
            });
        }
        if (requestDelayMs > 3000) {
            console.warn(
                'requestDelayMs is greater than 3000ms, this may result in blockhash expiration errors for signing messages/transactions',
            );
        }
    }

    /**
     * Add delay between concurrent requests
     */
    private async delay(index: number): Promise<void> {
        if (this.requestDelayMs > 0 && index > 0) {
            await new Promise(resolve => setTimeout(resolve, index * this.requestDelayMs));
        }
    }

    /**
     * Fetch the public key from Fireblocks API
     * @param correlationId - Optional correlation ID for tracing
     */
    private async fetchPublicKey(correlationId?: string): Promise<Address> {
        const uri = `/v1/vault/accounts/${this.vaultAccountId}/${this.assetId}/addresses_paginated`;
        const token = await createJwt(this.apiKey, this.privateKeyPem, uri, '');
        const reqCorrelationId = correlationId ?? generateCorrelationId();

        const url = `${this.apiBaseUrl}${uri}`;
        const response = await fetchWithTimeout(url, {
            headers: {
                Authorization: `Bearer ${token}`,
                'X-API-Key': this.apiKey,
            },
            method: 'GET',
            timeoutMs: this.timeoutMs,
            retry: this.retryConfig,
            correlationId: reqCorrelationId,
        });

        if (!response.ok) {
            const errorText = await response.text().catch(() => 'Failed to read error response');
            throwSignerError(SignerErrorCode.REMOTE_API_ERROR, {
                message: `Fireblocks API error: ${response.status}`,
                response: errorText,
                status: response.status,
                correlationId: reqCorrelationId,
            });
        }

        let addressesResponse: VaultAddressesResponse;
        try {
            addressesResponse = (await response.json()) as VaultAddressesResponse;
        } catch {
            throwSignerError(SignerErrorCode.PARSING_ERROR, {
                message: 'Failed to parse Fireblocks response',
                correlationId: reqCorrelationId,
            });
        }

        const firstAddress = addressesResponse.addresses[0]?.address;
        if (!firstAddress) {
            throwSignerError(SignerErrorCode.INVALID_PUBLIC_KEY, {
                message: 'No addresses found in Fireblocks vault',
                correlationId: reqCorrelationId,
            });
        }

        try {
            assertIsAddress(firstAddress);
            return firstAddress as Address;
        } catch {
            throwSignerError(SignerErrorCode.INVALID_PUBLIC_KEY, {
                message: 'Invalid address from Fireblocks',
                correlationId: reqCorrelationId,
            });
        }
    }

    /**
     * Make an authenticated request to Fireblocks API
     * @param method - HTTP method
     * @param uri - API endpoint URI
     * @param body - Optional request body
     * @param correlationId - Optional correlation ID for tracing
     */
    private async request<T>(method: string, uri: string, body?: unknown, correlationId?: string): Promise<T> {
        const bodyStr = body ? JSON.stringify(body) : '';
        const token = await createJwt(this.apiKey, this.privateKeyPem, uri, bodyStr);
        const reqCorrelationId = correlationId ?? generateCorrelationId();

        const url = `${this.apiBaseUrl}${uri}`;
        const response = await fetchWithTimeout(url, {
            body: body ? bodyStr : undefined,
            headers: {
                Authorization: `Bearer ${token}`,
                'Content-Type': 'application/json',
                'X-API-Key': this.apiKey,
            },
            method,
            timeoutMs: this.timeoutMs,
            retry: this.retryConfig,
            correlationId: reqCorrelationId,
        });

        if (!response.ok) {
            const errorText = await response.text().catch(() => 'Failed to read error response');
            throwSignerError(SignerErrorCode.REMOTE_API_ERROR, {
                message: `Fireblocks API error: ${response.status}`,
                response: errorText,
                status: response.status,
                correlationId: reqCorrelationId,
            });
        }

        try {
            return (await response.json()) as T;
        } catch {
            throwSignerError(SignerErrorCode.PARSING_ERROR, {
                message: 'Failed to parse Fireblocks response',
                correlationId: reqCorrelationId,
            });
        }
    }

    /**
     * Sign raw bytes using Fireblocks RAW operation
     * @param messageBytes - The message bytes to sign
     * @param correlationId - Optional correlation ID for tracing
     */
    private async signRawBytes(messageBytes: Uint8Array, correlationId?: string): Promise<SignatureBytes> {
        const hexContent = bytesToHex(messageBytes);
        const reqCorrelationId = correlationId ?? generateCorrelationId();

        const request: CreateTransactionRequest = {
            assetId: this.assetId,
            extraParameters: {
                rawMessageData: {
                    messages: [{ content: hexContent }],
                },
            },
            operation: 'RAW',
            source: {
                id: this.vaultAccountId,
                type: 'VAULT_ACCOUNT',
            },
        };

        const createResponse = await this.request<CreateTransactionResponse>('POST', '/v1/transactions', request, reqCorrelationId);
        return await this.pollForSignature(createResponse.id, reqCorrelationId);
    }

    /**
     * Sign a transaction using Fireblocks PROGRAM_CALL operation
     * This broadcasts the transaction to Solana through Fireblocks
     * @param transaction - The transaction to sign
     * @param correlationId - Optional correlation ID for tracing
     */
    private async signWithProgramCall(
        transaction: Transaction & TransactionWithinSizeLimit & TransactionWithLifetime,
        correlationId?: string,
    ): Promise<SignatureBytes> {
        // Use the same serialization as Privy - proper wire format with all signatures
        const base64WireTransaction = getBase64EncodedWireTransaction(transaction);
        const reqCorrelationId = correlationId ?? generateCorrelationId();

        const request: CreateTransactionRequest = {
            assetId: this.assetId,
            extraParameters: {
                programCallData: base64WireTransaction,
            },
            operation: 'PROGRAM_CALL',
            source: {
                id: this.vaultAccountId,
                type: 'VAULT_ACCOUNT',
            },
        };

        const createResponse = await this.request<CreateTransactionResponse>('POST', '/v1/transactions', request, reqCorrelationId);
        return await this.pollForSignature(createResponse.id, reqCorrelationId);
    }

    /**
     * Poll for transaction completion and extract signature
     * @param transactionId - The Fireblocks transaction ID to poll
     * @param correlationId - Optional correlation ID for tracing
     */
    private async pollForSignature(transactionId: string, correlationId?: string): Promise<SignatureBytes> {
        const uri = `/v1/transactions/${transactionId}`;
        const reqCorrelationId = correlationId ?? generateCorrelationId();

        for (let attempt = 0; attempt < this.maxPollAttempts; attempt++) {
            const txResponse = await this.request<TransactionResponse>('GET', uri, undefined, `${reqCorrelationId}_poll_${attempt}`);

            const status = txResponse.status as FireblocksTransactionStatus;

            if (txResponse.status === 'COMPLETED') {
                // Try signedMessages first (RAW signing - hex encoded)
                const fullSig = txResponse.signedMessages?.[0]?.signature?.fullSig;
                if (fullSig) {
                    const sigBytes = hexToBytes(fullSig);
                    if (sigBytes.length !== 64) {
                        throwSignerError(SignerErrorCode.SIGNING_FAILED, {
                            message: `Invalid signature length: expected 64 bytes, got ${sigBytes.length}`,
                            correlationId: reqCorrelationId,
                        });
                    }
                    return sigBytes as SignatureBytes;
                }

                // Try txHash (PROGRAM_CALL - base58 encoded signature)
                if (txResponse.txHash) {
                    const sigBytes = getBase58Encoder().encode(txResponse.txHash);
                    if (sigBytes.length !== 64) {
                        throwSignerError(SignerErrorCode.SIGNING_FAILED, {
                            message: `Invalid txHash length: expected 64 bytes, got ${sigBytes.length}`,
                            correlationId: reqCorrelationId,
                        });
                    }
                    return sigBytes as SignatureBytes;
                }

                throwSignerError(SignerErrorCode.SIGNING_FAILED, {
                    message: 'No signature found in response (no signedMessages or txHash)',
                    correlationId: reqCorrelationId,
                });
            }

            // Check for terminal failure statuses
            if (TERMINAL_STATUSES.has(status)) {
                throwSignerError(SignerErrorCode.SIGNING_FAILED, {
                    message: `Transaction failed with status: ${txResponse.status}`,
                    correlationId: reqCorrelationId,
                });
            }

            // Wait before next poll
            await new Promise(resolve => setTimeout(resolve, this.pollIntervalMs));
        }

        throwSignerError(SignerErrorCode.SIGNING_FAILED, {
            message: `Transaction did not complete within ${this.maxPollAttempts} attempts`,
            correlationId: reqCorrelationId,
        });
    }

    /**
     * Sign multiple messages using Fireblocks
     * @param messages - The messages to sign
     * @returns The signature dictionaries
     */
    async signMessages(messages: readonly SignableMessage[]): Promise<readonly SignatureDictionary[]> {
        this.ensureInitialized();

        // Generate a batch correlation ID for all messages
        const batchCorrelationId = generateCorrelationId();

        return await Promise.all(
            messages.map(async (message, index) => {
                await this.delay(index);
                const correlationId = `${batchCorrelationId}_msg_${index}`;
                const messageBytes =
                    message.content instanceof Uint8Array
                        ? message.content
                        : new Uint8Array(Array.from(message.content));
                const signatureBytes = await this.signRawBytes(messageBytes, correlationId);
                return createSignatureDictionary({
                    signature: signatureBytes,
                    signerAddress: this.address,
                });
            }),
        );
    }

    /**
     * Sign multiple transactions using Fireblocks
     * @param transactions - The transactions to sign
     * @returns The signature dictionaries
     */
    async signTransactions(
        transactions: readonly (Transaction & TransactionWithinSizeLimit & TransactionWithLifetime)[],
    ): Promise<readonly SignatureDictionary[]> {
        this.ensureInitialized();

        // Generate a batch correlation ID for all transactions
        const batchCorrelationId = generateCorrelationId();

        return await Promise.all(
            transactions.map(async (transaction, index) => {
                await this.delay(index);
                const correlationId = `${batchCorrelationId}_tx_${index}`;
                const signatureBytes = this.useProgramCall
                    ? await this.signWithProgramCall(transaction, correlationId)
                    : await this.signRawBytes(new Uint8Array(transaction.messageBytes), correlationId);
                return createSignatureDictionary({
                    signature: signatureBytes,
                    signerAddress: this.address,
                });
            }),
        );
    }

    /**
     * Check if Fireblocks API is available
     */
    async isAvailable(): Promise<boolean> {
        try {
            const uri = `/v1/vault/accounts/${this.vaultAccountId}`;
            const token = await createJwt(this.apiKey, this.privateKeyPem, uri, '');

            const url = `${this.apiBaseUrl}${uri}`;
            const response = await fetchWithTimeout(url, {
                headers: {
                    Authorization: `Bearer ${token}`,
                    'X-API-Key': this.apiKey,
                },
                method: 'GET',
                timeoutMs: this.timeoutMs,
                // Don't retry for health checks - fail fast
                retry: { maxRetries: 0 },
            });

            return response.ok;
        } catch {
            return false;
        }
    }

    /**
     * Ensure the signer has been initialized
     */
    private ensureInitialized(): void {
        if (!this.initialized) {
            throwSignerError(SignerErrorCode.SIGNER_NOT_INITIALIZED, {
                message: 'Signer not initialized. Call init() first.',
            });
        }
    }
}

/**
 * Convert Uint8Array to hex string
 */
function bytesToHex(bytes: Uint8Array): string {
    return Array.from(bytes)
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
}

/**
 * Convert hex string to Uint8Array
 */
function hexToBytes(hex: string): Uint8Array {
    const cleanHex = hex.startsWith('0x') ? hex.slice(2) : hex;
    const bytes = new Uint8Array(cleanHex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(cleanHex.substring(i * 2, i * 2 + 2), 16);
    }
    return bytes;
}
