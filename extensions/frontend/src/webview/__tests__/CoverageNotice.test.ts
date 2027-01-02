// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

import { h } from 'preact';
import { renderToString } from 'preact-render-to-string';
import { CliResult } from '../../shared/types';
import { App } from '../App';
import { DoneView } from '../views/DoneView';
import { EmptyView } from '../views/EmptyView';

const mockGaps = {
  count: 7, needed: 9,
  files: Array.from({ length: 7 }, (_, i) => ({ path: `docs/${i}.md`, detail: 'file type not reviewed' })),
};

jest.mock('../styles/global.css', () => ({}), { virtual: true });
jest.mock('../store', () => {
  const store = jest.requireActual('../store');
  return {
    ...store,
    get initialState() {
      const result = { status: 'complete', comments: [], warnings: [], gaps: mockGaps };
      return { ...store.initialState, view: 'empty', session: { state: 'empty', result } };
    },
  };
});

describe('a review that did not cover every file', () => {
  const gaps = mockGaps;
  const title = 'Not a full review: 7 of 9 files were not fully reviewed';

  it('does not say it passed when there are no findings', () => {
    const html = renderToString(h(EmptyView, { gaps }));
    expect(html).toContain('0 comments');
    expect(html).toContain(title);
    expect(html).toContain('<code>docs/4.md</code> file type not reviewed');
    expect(html).not.toContain('docs/5.md');
    expect(html).toContain('<li>+2</li>');
    expect(html).not.toContain('Passed');
  });

  it('reaches the empty screen of the app', () => {
    const html = renderToString(h(App, {}));
    expect(html).toContain(title);
    expect(html).not.toContain('Passed');
  });

  it('says so above the findings', () => {
    const result: CliResult = { status: 'complete', comments: [{ path: 'a.go', content: 'bug', startLine: 1, endLine: 1 }], warnings: [], gaps };
    const html = renderToString(h(DoneView, {
      result, commentStatus: {}, commentJumpable: {}, logs: [], onOpen: () => {}, onAction: () => {},
    }));
    expect(html.indexOf(title)).toBeGreaterThan(-1);
    expect(html.indexOf(title)).toBeLessThan(html.indexOf('comment-card'));
  });

  it('still says a full review passed', () => {
    const html = renderToString(h(EmptyView, {}));
    expect(html).toContain('No issues found · Passed');
    expect(html).not.toContain('coverage-notice');
  });
});
