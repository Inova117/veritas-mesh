export function stripHoconComments(input: string): string {
  let out = '';
  let i = 0;
  let inDouble = false;
  let inTriple = false;

  while (i < input.length) {
    if (!inDouble && input.slice(i, i + 3) === '"""') {
      inTriple = !inTriple;
      out += '"""';
      i += 3;
      continue;
    }
    if (!inTriple && input[i] === '"' && input[i - 1] !== '\\') {
      inDouble = !inDouble;
      out += input[i++];
      continue;
    }
    if (!inDouble && !inTriple) {
      if (input[i] === '#' || (input[i] === '/' && input[i + 1] === '/')) {
        while (i < input.length && input[i] !== '\n') i++;
        continue;
      }
    }
    out += input[i++];
  }
  return out;
}

export class HoconParser {
  private src: string;
  private pos = 0;

  constructor(src: string) {
    this.src = stripHoconComments(src);
  }

  private skipWs(): void {
    while (this.pos < this.src.length) {
      const ch = this.src[this.pos];
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === ',') this.pos++;
      else break;
    }
  }

  parseRoot(): Record<string, unknown> {
    this.skipWs();
    if (this.src[this.pos] === '{') return this.parseObject();
    return this.parseObjectBody(false);
  }

  private parseObject(): Record<string, unknown> {
    this.expect('{');
    const obj = this.parseObjectBody(true);
    this.expect('}');
    return obj;
  }

  private parseObjectBody(insideBraces: boolean): Record<string, unknown> {
    const obj: Record<string, unknown> = {};
    while (true) {
      this.skipWs();
      if (this.pos >= this.src.length) break;
      if (insideBraces && this.src[this.pos] === '}') break;

      const key = this.parseKey();
      this.skipWs();

      const sep = this.src[this.pos];
      if (sep === ':' || sep === '=') this.pos++;
      else if (sep !== '{') {
        throw new Error(`HOCON syntax error near key "${key}" at position ${this.pos}: expected ":", "=" or "{"`);
      }

      this.skipWs();
      obj[key] = this.parseValue();
    }
    return obj;
  }

  private parseArray(): unknown[] {
    this.expect('[');
    const arr: unknown[] = [];
    while (true) {
      this.skipWs();
      if (this.pos >= this.src.length) throw new Error('Unterminated HOCON array');
      if (this.src[this.pos] === ']') {
        this.pos++;
        break;
      }
      arr.push(this.parseValue());
    }
    return arr;
  }

  private parseValue(): unknown {
    this.skipWs();
    const ch = this.src[this.pos];
    if (ch === '{') return this.parseObject();
    if (ch === '[') return this.parseArray();
    if (this.src.slice(this.pos, this.pos + 3) === '"""') return this.parseTripleString();
    if (ch === '"') return this.parseQuotedString();

    const start = this.pos;
    while (this.pos < this.src.length && !/[\n\r,}\]]/.test(this.src[this.pos])) this.pos++;
    const raw = this.src.slice(start, this.pos).trim();
    if (raw === 'true') return true;
    if (raw === 'false') return false;
    if (raw === 'null') return null;
    if (/^-?\d+(\.\d+)?$/.test(raw)) return Number(raw);
    return raw;
  }

  private parseKey(): string {
    this.skipWs();
    if (this.src[this.pos] === '"') return this.parseQuotedString();
    const start = this.pos;
    while (this.pos < this.src.length && !/[\s:=,{}[\]]/.test(this.src[this.pos])) this.pos++;
    const key = this.src.slice(start, this.pos).trim();
    if (!key) throw new Error(`Expected HOCON key at position ${this.pos}`);
    return key;
  }

  private parseTripleString(): string {
    this.pos += 3;
    const end = this.src.indexOf('"""', this.pos);
    if (end === -1) throw new Error('Unterminated HOCON triple-quoted string');
    const content = this.src.slice(this.pos, end).trim();
    this.pos = end + 3;
    return content;
  }

  private parseQuotedString(): string {
    this.expect('"');
    let out = '';
    while (this.pos < this.src.length) {
      const ch = this.src[this.pos++];
      if (ch === '\\' && this.pos < this.src.length) {
        const next = this.src[this.pos++];
        if (next === 'n') out += '\n';
        else if (next === 't') out += '\t';
        else if (next === 'r') out += '\r';
        else out += next;
      } else if (ch === '"') {
        return out;
      } else {
        out += ch;
      }
    }
    throw new Error('Unterminated HOCON string');
  }

  private expect(ch: string): void {
    this.skipWs();
    if (this.src[this.pos] !== ch) {
      throw new Error(`Expected "${ch}" at position ${this.pos}, got "${this.src[this.pos] ?? 'EOF'}"`);
    }
    this.pos++;
  }
}
