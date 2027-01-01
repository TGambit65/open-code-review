import { useEffect, useRef } from 'react';
export function Counter({ count }: { count: number }) {
  const latest = useRef(0);
  const expensive = useRef<Map<string, string> | null>(null);
  if (expensive.current === null) { expensive.current = new Map(); }
  useEffect(() => { latest.current = count; });
  function reset() { latest.current = 0; }
  const bump = () => { latest.current = 9; };
  const store = { current: 0 };
  store.current = count;
  return <button onClick={() => { latest.current = 7; reset(); }}>{count}</button>;
}
