/**
 * O(1) bounded LRU Map extending native Map using insertion-order semantics.
 * Prevents unbounded memory growth in long-running browser agent sessions while
 * remaining 100% assignable to `Map<K, V>`.
 */
export class BoundedLruMap<K, V> extends Map<K, V> {
  private readonly maxEntries: number;
  private readonly onEvict?: (key: K, value: V) => void;

  constructor(maxEntries: number, onEvict?: (key: K, value: V) => void) {
    super();
    if (maxEntries < 1) throw new Error('BoundedLruMap maxEntries must be >= 1');
    this.maxEntries = maxEntries;
    this.onEvict = onEvict;
  }

  get capacity(): number {
    return this.maxEntries;
  }

  override get(key: K): V | undefined {
    if (!super.has(key)) return undefined;
    const val = super.get(key) as V;
    super.delete(key);
    super.set(key, val);
    return val;
  }

  override set(key: K, value: V): this {
    if (super.has(key)) {
      // Update in-place to remain safe if called inside a live Map iterator
      super.set(key, value);
      return this;
    }
    if (super.size >= this.maxEntries) {
      const oldestKey = super.keys().next().value;
      if (oldestKey !== undefined) {
        const oldestVal = super.get(oldestKey) as V;
        super.delete(oldestKey);
        this.onEvict?.(oldestKey, oldestVal);
      }
    }
    super.set(key, value);
    return this;
  }
}
