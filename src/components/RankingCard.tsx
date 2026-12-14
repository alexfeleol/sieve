import React from 'react';

export interface RankingItem {
  name: string;
  count: number;
  key?: string;
}

export interface RankingCardProps {
  title: string;
  icon: React.ReactNode;
  items: RankingItem[];
  emptyText?: string;
  badge?: React.ReactNode;
  accentBarClass?: string;
  badgeTextClass?: string;
  maskNames?: boolean;
  onItemClick?: (item: RankingItem) => void;
  activeKey?: string | null;
}

export const RankingCard: React.FC<RankingCardProps> = React.memo(
  ({
    title,
    icon,
    items,
    emptyText = 'Nenhum registro disponível',
    badge,
    accentBarClass = 'bg-cyan-500/70',
    badgeTextClass = 'text-cyan-400',
    maskNames = false,
    onItemClick,
    activeKey,
  }) => {
    const maxCount = items.length > 0 ? Math.max(...items.map((i) => i.count), 1) : 1;

    return (
      <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 flex flex-col justify-between shadow-lg">
        <div>
          <div className="flex items-center justify-between gap-2 mb-4">
            <div className="flex items-center gap-2 min-w-0">
              {icon}
              <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-zinc-300 truncate">
                {title}
              </h3>
            </div>
            {badge}
          </div>

          {items.length === 0 ? (
            <p className="text-xs font-mono text-zinc-500 italic py-4 text-center">{emptyText}</p>
          ) : (
            <div className="space-y-2.5">
              {items.map((item, idx) => {
                const widthPct = Math.max(8, Math.round((item.count / maxCount) * 100));
                const displayName = maskNames
                  ? '•'.repeat(Math.min(Math.max(item.name.length, 6), 12))
                  : item.name;
                const isSelected = Boolean(activeKey && item.key && activeKey === item.key);

                if (onItemClick) {
                  return (
                    <button
                      key={`${item.name}-${idx}`}
                      type="button"
                      onClick={() => onItemClick(item)}
                      aria-pressed={isSelected}
                      className={`w-full text-left p-1.5 -mx-1.5 rounded-lg transition-colors cursor-pointer ${
                        isSelected
                          ? 'bg-cyan-950/50 ring-1 ring-cyan-500/60'
                          : 'hover:bg-zinc-900/80'
                      }`}
                    >
                      <div className="flex items-center justify-between text-xs font-mono mb-1 gap-2">
                        <span className="text-zinc-200 truncate" title={maskNames ? 'Oculto' : item.name}>
                          {idx + 1}. {displayName}
                        </span>
                        <span className={`font-bold shrink-0 ${badgeTextClass}`}>{item.count}</span>
                      </div>
                      <div className="w-full h-1.5 bg-zinc-900 rounded-full overflow-hidden">
                        <div
                          className={`h-full rounded-full transition-all ${accentBarClass}`}
                          style={{ width: `${widthPct}%` }}
                        />
                      </div>
                    </button>
                  );
                }

                return (
                  <div key={`${item.name}-${idx}`} className="space-y-1">
                    <div className="flex items-center justify-between text-xs font-mono gap-2">
                      <span className="text-zinc-200 truncate" title={maskNames ? 'Oculto' : item.name}>
                        {idx + 1}. {displayName}
                      </span>
                      <span className={`font-bold shrink-0 ${badgeTextClass}`}>{item.count}</span>
                    </div>
                    <div className="w-full h-1.5 bg-zinc-900 rounded-full overflow-hidden">
                      <div
                        className={`h-full rounded-full transition-all ${accentBarClass}`}
                        style={{ width: `${widthPct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    );
  }
);

RankingCard.displayName = 'RankingCard';
