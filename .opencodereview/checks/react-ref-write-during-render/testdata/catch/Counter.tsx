import { useRef } from 'react';

export function Counter({ count }: { count: number }) {
  const latest = useRef(0);
  latest.current = count;
  return <p>{count}</p>;
}
