// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

import { CoverageGaps } from '../../shared/types';
import { useT } from '../I18nProvider';

const SHOWN = 5;

export function CoverageNotice({ gaps }: { gaps: CoverageGaps }) {
  const t = useT();
  const more = gaps.count - Math.min(gaps.files.length, SHOWN);
  return (
    <div class="coverage-notice" role="status">
      <div class="cn-title">
        {t('view.gaps.title').replace('{count}', String(gaps.count)).replace('{needed}', String(gaps.needed))}
      </div>
      <ul>
        {gaps.files.slice(0, SHOWN).map((file) => (
          <li key={file.path}><code>{file.path}</code>{file.detail && ` ${file.detail}`}</li>
        ))}
        {more > 0 && <li>+{more}</li>}
      </ul>
    </div>
  );
}
