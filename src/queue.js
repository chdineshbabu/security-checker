import { logger } from './utils/logger.js';

/**
 * Resilient In-Memory Job Queue
 * Handles processing scan jobs sequentially to avoid resource exhaustion.
 */
class ScanQueue {
    constructor(concurrency = 1) {
        this.queue = [];
        this.running = 0;
        this.concurrency = concurrency;
    }

    /**
     * Enqueue a new scan task
     * @param {Function} task - Async function to execute
     * @param {object} meta - Job metadata for logging
     */
    async enqueue(task, meta = {}) {
        return new Promise((resolve, reject) => {
            this.queue.push({ task, resolve, reject, meta });
            logger.info({ ...meta, queueSize: this.queue.length }, 'Job enqueued');
            this.next();
        });
    }

    async next() {
        if (this.running >= this.concurrency || this.queue.length === 0) {
            return;
        }

        this.running++;
        const { task, resolve, reject, meta } = this.queue.shift();

        logger.info({ ...meta, running: this.running }, '🚀 Processing job from queue');

        try {
            const result = await task();
            resolve(result);
        } catch (err) {
            logger.error({ ...meta, err: err.message }, '❌ Job failed in queue');
            reject(err);
        } finally {
            this.running--;
            this.next();
        }
    }
}

export const scanQueue = new ScanQueue(1); // Process pushes one by one to protect AI rate limits
