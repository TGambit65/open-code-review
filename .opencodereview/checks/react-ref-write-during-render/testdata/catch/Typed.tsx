import { useEffect, useRef } from 'react';

export function Typed({ count }: { count: number }) {
  const latest = useRef<number | null>(null);
  useEffect(() => { latest.current = 1; });
  latest.current = count;
  return <p onClick={() => { latest.current = 2; }}>{count}</p>;
}
