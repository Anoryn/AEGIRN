import { describe, expect, it } from 'vitest';
import { formatBytes } from './format';

/** 与后端 collector-core::size_format 同语义：1024 进制、2 位小数去尾 0。 */
describe('formatBytes 字节数人类可读格式化', () => {
  it('小于 1024 保持 B', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1)).toBe('1 B');
    expect(formatBytes(1023)).toBe('1023 B');
  });

  it('1024 边界逐级换算', () => {
    expect(formatBytes(1024)).toBe('1 KB');
    expect(formatBytes(1024 * 1024)).toBe('1 MB');
    expect(formatBytes(1024 * 1024 * 1024)).toBe('1 GB');
    expect(formatBytes(1024 * 1024 * 1024 * 1024)).toBe('1 TB');
  });

  it('整数值不带多余的 0', () => {
    expect(formatBytes(50 * 1024 * 1024)).toBe('50 MB');
    expect(formatBytes(10 * 1024 * 1024)).toBe('10 MB');
    expect(formatBytes(1536)).toBe('1.5 KB');
  });

  it('最多保留两位小数（第三位四舍五入）', () => {
    // 50 MB + 16 KB = 50.015625 MB -> "50.02 MB"
    expect(formatBytes(50 * 1024 * 1024 + 16 * 1024)).toBe('50.02 MB');
    // 52432840 = 50.0039 MB -> "50 MB"
    expect(formatBytes(52432840)).toBe('50 MB');
    expect(formatBytes(1024 * 1024 + 512 * 1024)).toBe('1.5 MB');
  });

  it('非法输入与负值明确标注，不冒充 0', () => {
    expect(formatBytes(null)).toBe('暂无样本');
    expect(formatBytes(undefined)).toBe('暂无样本');
    expect(formatBytes(-1)).toBe('暂无样本');
    expect(formatBytes(Number.NaN)).toBe('暂无样本');
  });
});
