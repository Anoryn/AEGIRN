import { create } from 'zustand';
import { Modal } from 'antd';
import { Icon } from '../../lib/icons';
import type { ReactNode } from 'react';

/** 原型 notify() 的等价实现：底部居中通知条，2.6s 自动消失。 */
interface NoticeState {
  text: string;
  show: (text: string) => void;
  clear: () => void;
}

let timer: ReturnType<typeof setTimeout> | null = null;

export const useNotice = create<NoticeState>((set) => ({
  text: '',
  show: (text) => {
    if (timer) clearTimeout(timer);
    set({ text });
    timer = setTimeout(() => set({ text: '' }), 2600);
  },
  clear: () => {
    if (timer) clearTimeout(timer);
    set({ text: '' });
  },
}));

export function NoticeBar() {
  const text = useNotice((s) => s.text);
  return <div role="status" className="notice">{text}</div>;
}

/** 原型 modal() 的等价实现：antd Modal + 原型 dialog 样式。 */
export function AegirnModal({ title, onClose, children, wide }: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  wide?: boolean;
}) {
  return (
    <Modal
      open
      onCancel={onClose}
      title={title}
      footer={null}
      className={`aegirn-modal${wide ? ' wide-modal' : ''}`}
      maskClosable={false}
      destroyOnHidden
    >
      {children}
    </Modal>
  );
}

/** 原型 confirmBox()：危险操作二次确认。 */
export function ConfirmModal({ title, description, onConfirm, onClose, confirmLabel }: {
  title: string;
  description: ReactNode;
  onConfirm: () => void;
  onClose: () => void;
  confirmLabel?: string;
}) {
  return (
    <AegirnModal title={title} onClose={onClose}>
      <p>{description}</p>
      <div className="actions">
        <button type="button" className="btn" onClick={onClose}>取消</button>
        <button
          type="button"
          className="btn danger"
          onClick={() => { onClose(); onConfirm(); }}
        >
          {confirmLabel ?? `确认${title}`}
        </button>
      </div>
    </AegirnModal>
  );
}

/** 原型 kv()：键值行。 */
export function kv(k: string, v: ReactNode) {
  return <div className="kv"><span>{k}</span><span>{v}</span></div>;
}

/** 原型 icon()：图标按钮。 */
export function IconButton({ name, label, onClick, className = 'icon', size = 18, color }: {
  name: string;
  label: string;
  onClick?: () => void;
  className?: string;
  size?: number;
  color?: string;
}) {
  return (
    <button type="button" className={className} title={label} aria-label={label} onClick={onClick}>
      <Icon name={name} size={size} color={color} />
    </button>
  );
}

/** 原型 btn()：文本按钮。 */
export function Btn({ children, icon, onClick, variant = '', type = 'button', disabled, title }: {
  children?: ReactNode;
  icon?: string;
  onClick?: () => void;
  variant?: '' | 'lime' | 'danger' | 'flat' | 'slim';
  type?: 'button' | 'submit';
  disabled?: boolean;
  title?: string;
}) {
  return (
    <button type={type} className={`btn ${variant}`.trim()} onClick={onClick} disabled={disabled} title={title}>
      {icon ? <Icon name={icon} size={16} /> : null}
      {children}
    </button>
  );
}

/** 原型 empty()。 */
export function EmptyHint({ text }: { text: string }) {
  return <div className="empty"><Icon name="layers" size={36} />{text}</div>;
}
