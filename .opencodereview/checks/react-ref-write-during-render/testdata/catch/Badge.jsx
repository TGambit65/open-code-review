import React from 'react';

export const Badge = ({ label }) => {
  const text = React.useRef(label);
  text.current = label;
  return <span>{label}</span>;
};
