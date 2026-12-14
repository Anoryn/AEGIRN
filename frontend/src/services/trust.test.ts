import { describe, expect, it } from 'vitest';
import { trustCandidates } from './trust';

const HASH = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

describe('trustCandidates', () => {
  it('从证据中的路径派生路径 / 名称 / 目录前缀，并规范化大小写', () => {
    const candidates = trustCandidates({
      child_image_path: 'C:/Users/Public/Trojan.EXE',
    });
    expect(candidates).toEqual(
      expect.arrayContaining([
        { kind: 'process_path', value: 'c:\\users\\public\\trojan.exe', label: expect.stringContaining('trojan.exe') },
        { kind: 'process_name', value: 'trojan.exe', label: expect.stringContaining('trojan.exe') },
        { kind: 'file_path_prefix', value: 'c:\\users\\public', label: expect.stringContaining('c:\\users\\public') },
      ]),
    );
  });

  it('识别 64 位 SHA-256 并统一小写', () => {
    const candidates = trustCandidates({ sha256: HASH.toUpperCase() });
    expect(candidates).toContainEqual({
      kind: 'sha256',
      value: HASH,
      label: `SHA-256：${HASH}`,
    });
  });

  it('忽略普通文本与域名，不伪造候选', () => {
    expect(trustCandidates({ note: 'detected suspicious behavior', domain: 'example.com', count: 3 })).toEqual([]);
    expect(trustCandidates(null)).toEqual([]);
  });

  it('候选数量有上限，避免弹窗过长', () => {
    const evidence = Object.fromEntries(
      Array.from({ length: 20 }, (_, index) => [`path_${index}`, `C:\\Tools\\a${index}.exe`]),
    );
    expect(trustCandidates(evidence).length).toBeLessThanOrEqual(8);
  });
});
