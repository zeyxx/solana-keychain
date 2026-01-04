import { SignerErrorCode, throwSignerError } from './errors.js';

/**
 * Default timeout for fetch requests (10 seconds)
 */
export const DEFAULT_FETCH_TIMEOUT_MS = 10_000;

/**
 * Default retry configuration
 */
export const DEFAULT_RETRY_CONFIG: RetryConfig = {
    maxRetries: 3,
    baseDelayMs: 100,
    maxDelayMs: 5_000,
    retryableStatusCodes: [429, 500, 502, 503, 504],
};

/**
 * Configuration for retry behavior
 */
export interface RetryConfig {
    /** Maximum number of retry attempts (default: 3) */
    maxRetries: number;
    /** Base delay in ms for exponential backoff (default: 100) */
    baseDelayMs: number;
    /** Maximum delay in ms between retries (default: 5000) */
    maxDelayMs: number;
    /** HTTP status codes that should trigger a retry (default: [429, 500, 502, 503, 504]) */
    retryableStatusCodes: number[];
}

/**
 * Options for fetchWithTimeout
 */
export interface FetchWithTimeoutOptions extends RequestInit {
    /** Timeout in milliseconds (default: 10000) */
    timeoutMs?: number;
    /** Retry configuration */
    retry?: Partial<RetryConfig>;
    /** Request correlation ID for tracing */
    correlationId?: string;
}

/**
 * Result of a fetch operation with metadata
 */
export interface FetchResult<T> {
    data: T;
    correlationId: string;
    attempts: number;
    durationMs: number;
}

/**
 * Generate a correlation ID for request tracing
 */
export function generateCorrelationId(): string {
    return `req_${Date.now().toString(36)}_${Math.random().toString(36).substring(2, 9)}`;
}

/**
 * Calculate delay for exponential backoff with jitter
 */
function calculateBackoffDelay(attempt: number, config: RetryConfig): number {
    // Exponential backoff: baseDelay * 2^attempt
    const exponentialDelay = config.baseDelayMs * Math.pow(2, attempt);
    // Add jitter (±25%)
    const jitter = exponentialDelay * 0.25 * (Math.random() * 2 - 1);
    const delay = Math.min(exponentialDelay + jitter, config.maxDelayMs);
    return Math.floor(delay);
}

/**
 * Check if an error is retryable
 */
function isRetryableError(error: unknown): boolean {
    // Network errors are retryable
    if (error instanceof TypeError && error.message.includes('fetch')) {
        return true;
    }
    // AbortError from timeout is retryable
    if (error instanceof DOMException && error.name === 'AbortError') {
        return true;
    }
    return false;
}

/**
 * Check if a response status code is retryable
 */
function isRetryableStatus(status: number, config: RetryConfig): boolean {
    return config.retryableStatusCodes.includes(status);
}

/**
 * Fetch with timeout, retry logic, and correlation ID support.
 *
 * @param url - The URL to fetch
 * @param options - Fetch options with timeout and retry configuration
 * @returns Promise resolving to the fetch Response
 * @throws {SignerError} If the request fails after all retries or times out
 *
 * @example
 * ```typescript
 * const response = await fetchWithTimeout('https://api.example.com/sign', {
 *     method: 'POST',
 *     body: JSON.stringify(payload),
 *     timeoutMs: 5000,
 *     retry: { maxRetries: 3 },
 *     correlationId: 'tx_123',
 * });
 * ```
 */
export async function fetchWithTimeout(
    url: string,
    options: FetchWithTimeoutOptions = {},
): Promise<Response> {
    const {
        timeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
        retry: retryOptions,
        correlationId = generateCorrelationId(),
        ...fetchOptions
    } = options;

    const retryConfig: RetryConfig = {
        ...DEFAULT_RETRY_CONFIG,
        ...retryOptions,
    };

    let lastError: Error | undefined;
    let attempt = 0;

    while (attempt <= retryConfig.maxRetries) {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

        try {
            const response = await fetch(url, {
                ...fetchOptions,
                signal: controller.signal,
                headers: {
                    ...fetchOptions.headers,
                    'x-correlation-id': correlationId,
                    'x-attempt': String(attempt + 1),
                },
            });

            clearTimeout(timeoutId);

            // Check if we should retry based on status code
            if (!response.ok && isRetryableStatus(response.status, retryConfig) && attempt < retryConfig.maxRetries) {
                attempt++;
                const delay = calculateBackoffDelay(attempt, retryConfig);
                await new Promise(resolve => setTimeout(resolve, delay));
                continue;
            }

            return response;
        } catch (error) {
            clearTimeout(timeoutId);

            // Handle timeout
            if (error instanceof DOMException && error.name === 'AbortError') {
                lastError = new Error(`Request timed out after ${timeoutMs}ms`);

                if (attempt < retryConfig.maxRetries) {
                    attempt++;
                    const delay = calculateBackoffDelay(attempt, retryConfig);
                    await new Promise(resolve => setTimeout(resolve, delay));
                    continue;
                }

                throwSignerError(SignerErrorCode.HTTP_ERROR, {
                    message: `Request timed out after ${timeoutMs}ms (${attempt + 1} attempts)`,
                    url,
                    correlationId,
                    attempts: attempt + 1,
                });
            }

            // Handle retryable network errors
            if (isRetryableError(error) && attempt < retryConfig.maxRetries) {
                lastError = error instanceof Error ? error : new Error(String(error));
                attempt++;
                const delay = calculateBackoffDelay(attempt, retryConfig);
                await new Promise(resolve => setTimeout(resolve, delay));
                continue;
            }

            // Non-retryable error or exhausted retries
            throwSignerError(SignerErrorCode.HTTP_ERROR, {
                message: error instanceof Error ? error.message : 'Network request failed',
                cause: error,
                url,
                correlationId,
                attempts: attempt + 1,
            });
        }
    }

    // Should not reach here, but just in case
    throwSignerError(SignerErrorCode.HTTP_ERROR, {
        message: lastError?.message ?? 'Request failed after maximum retries',
        url,
        correlationId,
        attempts: attempt + 1,
    });
}

/**
 * Convenience wrapper for JSON API requests with timeout and retry
 *
 * @param url - The URL to fetch
 * @param options - Fetch options
 * @returns Promise resolving to parsed JSON data
 *
 * @example
 * ```typescript
 * const data = await fetchJson<SignResponse>('https://api.example.com/sign', {
 *     method: 'POST',
 *     body: JSON.stringify(payload),
 * });
 * ```
 */
export async function fetchJson<T>(
    url: string,
    options: FetchWithTimeoutOptions = {},
): Promise<FetchResult<T>> {
    const startTime = Date.now();
    const correlationId = options.correlationId ?? generateCorrelationId();

    const response = await fetchWithTimeout(url, {
        ...options,
        correlationId,
        headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
            ...options.headers,
        },
    });

    if (!response.ok) {
        const errorText = await response.text().catch(() => 'Failed to read error response');
        throwSignerError(SignerErrorCode.REMOTE_API_ERROR, {
            message: `API error: ${response.status}`,
            status: response.status,
            response: errorText,
            url,
            correlationId,
        });
    }

    let data: T;
    try {
        data = await response.json() as T;
    } catch (error) {
        throwSignerError(SignerErrorCode.PARSING_ERROR, {
            message: 'Failed to parse JSON response',
            cause: error,
            url,
            correlationId,
        });
    }

    return {
        data,
        correlationId,
        attempts: parseInt(response.headers.get('x-attempt') ?? '1', 10),
        durationMs: Date.now() - startTime,
    };
}
