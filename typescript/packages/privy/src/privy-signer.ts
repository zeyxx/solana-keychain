import { Address, assertIsAddress } from '@solana/addresses';
import { getBase64Decoder, getBase64Encoder, getUtf8Encoder } from '@solana/codecs-strings';
import {
    createSignatureDictionary,
    extractSignatureFromWireTransaction,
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
    Base64EncodedWireTransaction,
    getBase64EncodedWireTransaction,
    Transaction,
    TransactionMessageBytesBase64,
    TransactionWithinSizeLimit,
    TransactionWithLifetime,
} from '@solana/transactions';

import {
    SignatureBytesBase64,
    SignMessageRequest,
    SignMessageResponse,
    SignTransactionRequest,
    SignTransactionResponse,
    WalletResponse,
} from './types.js';

/**
 * Configuration for creating a PrivySigner
 */
export interface PrivySignerConfig {
    /** Optional custom API base URL (defaults to https://api.privy.io/v1) */
    apiBaseUrl?: string;
    /** Privy application ID */
    appId: string;
    /** Privy application secret */
    appSecret: string;
    /** Optional delay in ms between concurrent signing requests to avoid rate limits (default: 0) */
    requestDelayMs?: number;
    /** Request timeout in milliseconds (default: 10000) */
    timeoutMs?: number;
    /** Retry configuration for failed requests */
    retry?: Partial<RetryConfig>;
    /** Privy wallet ID */
    walletId: string;
}

/**
 * Privy-based signer using Privy's wallet API
 *
 * Features:
 * - Automatic timeout (default 10s)
 * - Exponential backoff retry on failures
 * - Request correlation IDs for tracing
 * - Rate limiting with configurable delays
 *
 * Note: Must initialize with create() to fetch the public key
 */
export class PrivySigner<TAddress extends string = string> implements SolanaSigner<TAddress> {
    readonly address!: Address<TAddress>;
    private readonly appId: string;
    private readonly appSecret: string;
    private readonly walletId: string;
    private readonly apiBaseUrl: string;
    private readonly requestDelayMs: number;
    private readonly timeoutMs: number;
    private readonly retryConfig: Partial<RetryConfig>;
    private initialized: boolean = false;

    private constructor(config: PrivySignerConfig) {
        if (!config.appId || !config.appSecret || !config.walletId) {
            throwSignerError(SignerErrorCode.CONFIG_ERROR, {
                message: 'Missing required configuration fields (appId, appSecret, or walletId)',
            });
        }
        this.appId = config.appId;
        this.appSecret = config.appSecret;
        this.walletId = config.walletId;
        this.apiBaseUrl = config.apiBaseUrl || 'https://api.privy.io/v1';
        this.requestDelayMs = config.requestDelayMs ?? 0;
        this.timeoutMs = config.timeoutMs ?? 10_000;
        this.retryConfig = config.retry ?? {};
        this.validateRequestDelayMs(this.requestDelayMs);
    }

    /**
     * Create and initialize a PrivySigner
     * Fetches the public key from Privy API during initialization
     */
    static async create<TAddress extends string = string>(config: PrivySignerConfig): Promise<PrivySigner<TAddress>> {
        const signer = new PrivySigner<TAddress>(config);
        const address = await signer.fetchPublicKey();
        // Use Object.defineProperty to set readonly field after construction
        Object.defineProperty(signer, 'address', {
            configurable: false,
            enumerable: true,
            value: address,
            writable: false,
        });
        signer.initialized = true;
        return signer;
    }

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

    private async delay(index: number): Promise<void> {
        if (this.requestDelayMs > 0 && index > 0) {
            await new Promise(resolve => setTimeout(resolve, index * this.requestDelayMs));
        }
    }

    /**
     * Get the Basic Auth header value
     */
    private getAuthHeader(): string {
        const credentials = `${this.appId}:${this.appSecret}`;
        const base64decoder = getBase64Decoder();
        const credentialsBytes = getUtf8Encoder().encode(credentials);
        return `Basic ${base64decoder.decode(credentialsBytes)}`;
    }

    /**
     * Get common headers for Privy API requests
     */
    private getHeaders(correlationId: string): Record<string, string> {
        return {
            Authorization: this.getAuthHeader(),
            'privy-app-id': this.appId,
            'x-correlation-id': correlationId,
        };
    }

    /**
     * Fetch the public key from Privy API
     */
    private async fetchPublicKey(correlationId?: string): Promise<Address<TAddress>> {
        const url = `${this.apiBaseUrl}/wallets/${this.walletId}`;
        const reqCorrelationId = correlationId ?? generateCorrelationId();

        const response = await fetchWithTimeout(url, {
            headers: this.getHeaders(reqCorrelationId),
            method: 'GET',
            timeoutMs: this.timeoutMs,
            retry: this.retryConfig,
            correlationId: reqCorrelationId,
        });

        if (!response.ok) {
            const errorText = await response.text().catch(() => 'Failed to read error response');
            throwSignerError(SignerErrorCode.REMOTE_API_ERROR, {
                message: `Privy API error: ${response.status}`,
                response: errorText,
                status: response.status,
                correlationId: reqCorrelationId,
            });
        }

        let walletInfo: WalletResponse<TAddress>;
        try {
            walletInfo = (await response.json()) as WalletResponse<TAddress>;
        } catch (error) {
            throwSignerError(SignerErrorCode.PARSING_ERROR, {
                cause: error,
                message: 'Failed to parse Privy response',
                correlationId: reqCorrelationId,
            });
        }

        if (!walletInfo.address) {
            throwSignerError(SignerErrorCode.REMOTE_API_ERROR, {
                message: 'Missing address in Privy wallet response',
                correlationId: reqCorrelationId,
            });
        }

        assertIsAddress(walletInfo.address);
        return walletInfo.address;
    }

    /**
     * Get the signature bytes from a base64 encoded signature
     * @param signature - The base64 encoded signature
     * @returns The signature bytes
     */
    private getSignatureBytes(signature: SignatureBytesBase64): SignatureBytes {
        const encoder = getBase64Encoder();
        const signatureBytes = encoder.encode(signature) as SignatureBytes;
        return signatureBytes;
    }

    /**
     * Sign a base64 encoded wire transaction using Privy API
     * @param base64WireTransaction - The base64 encoded wire transaction to sign
     * @param correlationId - Optional correlation ID for tracing
     * @returns The signed base64 encoded wire transaction
     */
    private async signTransaction(
        base64WireTransaction: Base64EncodedWireTransaction,
        correlationId?: string,
    ): Promise<Base64EncodedWireTransaction> {
        const url = `${this.apiBaseUrl}/wallets/${this.walletId}/rpc`;
        const reqCorrelationId = correlationId ?? generateCorrelationId();

        const request: SignTransactionRequest = {
            method: 'signTransaction',
            params: {
                encoding: 'base64',
                transaction: base64WireTransaction,
            },
        };

        const response = await fetchWithTimeout(url, {
            body: JSON.stringify(request),
            headers: {
                ...this.getHeaders(reqCorrelationId),
                'Content-Type': 'application/json',
            },
            method: 'POST',
            timeoutMs: this.timeoutMs,
            retry: this.retryConfig,
            correlationId: reqCorrelationId,
        });

        if (!response.ok) {
            const errorText = await response.text().catch(() => 'Failed to read error response');
            throwSignerError(SignerErrorCode.REMOTE_API_ERROR, {
                message: `Privy API signing error: ${response.status}`,
                response: errorText,
                status: response.status,
                correlationId: reqCorrelationId,
            });
        }

        let signResponse: SignTransactionResponse;
        try {
            signResponse = (await response.json()) as SignTransactionResponse;
        } catch (error) {
            throwSignerError(SignerErrorCode.PARSING_ERROR, {
                cause: error,
                message: 'Failed to parse Privy signing response',
                correlationId: reqCorrelationId,
            });
        }

        if (!signResponse.data?.signed_transaction) {
            throwSignerError(SignerErrorCode.REMOTE_API_ERROR, {
                message: 'Missing signed_transaction in Privy response',
                correlationId: reqCorrelationId,
            });
        }

        return signResponse.data.signed_transaction;
    }

    /**
     * Sign a base64 encoded message using Privy API
     * @param base64EncodedMessage - The base64 encoded message to sign
     * @param correlationId - Optional correlation ID for tracing
     * @returns The signature bytes
     */
    private async signMessage(
        base64EncodedMessage: TransactionMessageBytesBase64,
        correlationId?: string,
    ): Promise<SignatureBytes> {
        const url = `${this.apiBaseUrl}/wallets/${this.walletId}/rpc`;
        const reqCorrelationId = correlationId ?? generateCorrelationId();

        const request: SignMessageRequest = {
            method: 'signMessage',
            params: {
                encoding: 'base64',
                message: base64EncodedMessage,
            },
        };

        const response = await fetchWithTimeout(url, {
            body: JSON.stringify(request),
            headers: {
                ...this.getHeaders(reqCorrelationId),
                'Content-Type': 'application/json',
            },
            method: 'POST',
            timeoutMs: this.timeoutMs,
            retry: this.retryConfig,
            correlationId: reqCorrelationId,
        });

        if (!response.ok) {
            const errorText = await response.text().catch(() => 'Failed to read error response');
            throwSignerError(SignerErrorCode.REMOTE_API_ERROR, {
                message: `Privy API signing error: ${response.status}`,
                response: errorText,
                status: response.status,
                correlationId: reqCorrelationId,
            });
        }

        let signResponse: SignMessageResponse;
        try {
            signResponse = (await response.json()) as SignMessageResponse;
        } catch (error) {
            throwSignerError(SignerErrorCode.PARSING_ERROR, {
                cause: error,
                message: 'Failed to parse Privy signing response',
                correlationId: reqCorrelationId,
            });
        }

        if (!signResponse.data?.signature) {
            throwSignerError(SignerErrorCode.REMOTE_API_ERROR, {
                message: 'Missing signature in Privy response',
                correlationId: reqCorrelationId,
            });
        }

        return this.getSignatureBytes(signResponse.data.signature);
    }

    /**
     * Sign multiple messages using Privy API
     * @param messages - The messages to sign
     * @returns The signature dictionaries
     */
    async signMessages(messages: readonly SignableMessage[]): Promise<readonly SignatureDictionary[]> {
        // Generate a batch correlation ID for all messages
        const batchCorrelationId = generateCorrelationId();

        return await Promise.all(
            messages.map(async (message, index) => {
                await this.delay(index);
                const correlationId = `${batchCorrelationId}_msg_${index}`;
                const base64EncodedMessage = getBase64Decoder().decode(
                    message.content,
                ) as TransactionMessageBytesBase64;
                const signatureBytes = await this.signMessage(base64EncodedMessage, correlationId);
                return createSignatureDictionary({
                    signature: signatureBytes,
                    signerAddress: this.address,
                });
            }),
        );
    }

    /**
     * Sign multiple transactions using Privy API
     * @param transactions - The transactions to sign
     * @returns The signature dictionaries
     */
    async signTransactions(
        transactions: readonly (Transaction & TransactionWithinSizeLimit & TransactionWithLifetime)[],
    ): Promise<readonly SignatureDictionary[]> {
        // Generate a batch correlation ID for all transactions
        const batchCorrelationId = generateCorrelationId();

        return await Promise.all(
            transactions.map(async (transaction, index) => {
                await this.delay(index);
                const correlationId = `${batchCorrelationId}_tx_${index}`;
                const wireTransaction = getBase64EncodedWireTransaction(transaction);
                const signedTx = await this.signTransaction(wireTransaction, correlationId);
                return extractSignatureFromWireTransaction({
                    base64WireTransaction: signedTx,
                    signerAddress: this.address,
                });
            }),
        );
    }

    /**
     * Check if the Privy signer is available
     * @returns True if the Privy signer is available, false otherwise
     */
    async isAvailable(): Promise<boolean> {
        if (!this.initialized) {
            return false;
        }

        try {
            await this.fetchPublicKey();
            return true;
        } catch {
            return false;
        }
    }
}
