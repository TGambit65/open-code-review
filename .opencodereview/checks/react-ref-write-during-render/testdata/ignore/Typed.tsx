import { useCallback, useEffect, useRef } from 'react';
import { make } from './make';

export function Typed({ count }: { count: number }) {
  const latest = useRef<number | null>(null);
  if (latest.current === null) { latest.current = make('a'); }
  if (latest.current == null) { latest.current = make('b'); }
  if (null === latest.current) { latest.current = make('c'); }
  if (latest.current === undefined) { latest.current = make('d'); }
  if (!latest.current) latest.current = make('e');
  useEffect(() => { latest.current = make('f'); return () => { latest.current = make('g'); }; });
  useEffect(function () { latest.current = make('h'); });
  const save = useCallback(() => { latest.current = make('i'); }, []);
  const short = () => (latest.current = make('j'));
  function reset() { if (count) { latest.current = make('k'); } }
  const methods = { set() { latest.current = make('l'); } };
  const arrows = { set: () => { latest.current = make('m'); } };
  return <p ref={() => { latest.current = make('n'); }} onClick={() => (latest.current = make('o'))}>{count}</p>;
}

export function useStore<T>(value: T) {
  const stored = useRef<T>(value);
  return { set() { stored.current = make('p'); }, clear: () => { stored.current = make('q'); } };
}
