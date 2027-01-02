// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

import { useState } from 'preact/hooks';
import { CoverageGaps, LogLine } from '../../shared/types';
import { CoverageNotice } from '../components/CoverageNotice';
import { LogViewer } from '../components/LogViewer';
import { useT } from '../I18nProvider';

interface Props { logs?: LogLine[]; gaps?: CoverageGaps; }

export function EmptyView({ logs = [], gaps }: Props) {
  const [showLogs, setShowLogs] = useState(false);
  const t = useT();
  return (
    <div class="action-empty" style="display:block">
      {gaps ? (
        <>
          <div class="done-summary"><span class="ds-dot"></span><span>0 {t('view.done.comments')}</span></div>
          <CoverageNotice gaps={gaps} />
        </>
      ) : (
        <div class="empty-note">
          <div class="en-dot"></div>
          <div class="en-text">{t('view.empty.noIssues')}</div>
        </div>
      )}

      {logs.length > 0 && (
        <div class="logs-disclosure">
          <button class="logs-toggle" onClick={() => setShowLogs(!showLogs)}>
            <span class={`logs-toggle-arrow${showLogs ? ' open' : ''}`}></span>
            {t('view.empty.processLog')}
          </button>
          {showLogs && <LogViewer logs={logs} />}
        </div>
      )}
    </div>
  );
}
