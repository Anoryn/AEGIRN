import '@testing-library/jest-dom/vitest';

// ---- jsdom 补齐：以下 polyfill 只补平台缺失能力，不改变任何被测行为 ----
// 说明：这些补丁原先分散在各组件测试文件里，重复实现且容易遗漏；统一放到 setup
// 后，所有 jsdom 测试共享同一套确定性环境，避免各文件重复付出初始化成本。

// antd 的响应式断点依赖 matchMedia，jsdom 未实现。
if (!window.matchMedia) {
  Object.defineProperty(window, 'matchMedia', {
    writable: true,
    value: (query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    }),
  });
}

// antd Table/Tooltip 使用 ResizeObserver，jsdom 未实现。
if (!window.ResizeObserver) {
  window.ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  } as unknown as typeof ResizeObserver;
}

// jsdom 未实现 IntersectionObserver（antd Table 虚拟滚动 / Affix 会探测）。
if (!window.IntersectionObserver) {
  window.IntersectionObserver = class {
    root = null;
    rootMargin = '';
    thresholds: number[] = [];
    observe() {}
    unobserve() {}
    disconnect() {}
    takeRecords() {
      return [];
    }
  } as unknown as typeof IntersectionObserver;
}

// jsdom 的 getComputedStyle 对伪元素分支直接抛 "Not implemented"，而 rc-util 测量滚动条
// 时会反复传入 `::webkit-scrollbar`，每次抛错都要构造 Error + 堆栈，是组件测试里最大
// 的单点开销。这里只对伪元素返回空声明，真实元素的取值仍走原生实现。
const nativeGetComputedStyle = window.getComputedStyle.bind(window);
window.getComputedStyle = ((element: Element, pseudoElement?: string | null) =>
  pseudoElement
    ? ({ getPropertyValue: () => '' } as unknown as CSSStyleDeclaration)
    : nativeGetComputedStyle(element)) as typeof window.getComputedStyle;

// jsdom 未实现滚动 API，antd 的 rc-table / rc-util 在布局效应中会调用，缺失时会打印
// "Not implemented" 并向 stderr 写堆栈。
if (!window.scrollTo) {
  window.scrollTo = (() => {}) as typeof window.scrollTo;
}
if (!Element.prototype.scrollIntoView) {
  Element.prototype.scrollIntoView = () => {};
}
