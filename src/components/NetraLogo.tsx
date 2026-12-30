interface NetraLogoProps {
  size?: number;
  className?: string;
}

export function NetraLogo({ size = 32, className = '' }: NetraLogoProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-label="NETRA logo"
    >
      <rect width="40" height="40" rx="10" fill="#0B162B" stroke="#1E3A5F" strokeWidth="1.25" />
      <path
        d="M6.5 20C10.2 13.4 14.8 10.5 20 10.5C25.2 10.5 29.8 13.4 33.5 20C29.8 26.6 25.2 29.5 20 29.5C14.8 29.5 10.2 26.6 6.5 20Z"
        stroke="url(#netra_eye_grad)"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <line x1="12.5" y1="20" x2="20" y2="14.5" stroke="#22D3EE" strokeOpacity="0.45" strokeWidth="1" />
      <line x1="12.5" y1="20" x2="20" y2="25.5" stroke="#3B82F6" strokeOpacity="0.45" strokeWidth="1" />
      <line x1="27.5" y1="20" x2="20" y2="14.5" stroke="#22D3EE" strokeOpacity="0.45" strokeWidth="1" />
      <line x1="27.5" y1="20" x2="20" y2="25.5" stroke="#3B82F6" strokeOpacity="0.45" strokeWidth="1" />
      <circle cx="20" cy="20" r="5" fill="#0D1F3C" stroke="#22D3EE" strokeWidth="1.75" />
      <circle cx="20" cy="20" r="2.1" fill="#3B82F6" />
      <circle cx="12.5" cy="20" r="1.4" fill="#22D3EE" />
      <circle cx="27.5" cy="20" r="1.4" fill="#22D3EE" />
      <circle cx="20" cy="14.5" r="1.25" fill="#60A5FA" />
      <circle cx="20" cy="25.5" r="1.25" fill="#60A5FA" />
      <defs>
        <linearGradient id="netra_eye_grad" x1="6.5" y1="10.5" x2="33.5" y2="29.5" gradientUnits="userSpaceOnUse">
          <stop stopColor="#3B82F6" />
          <stop offset="1" stopColor="#22D3EE" />
        </linearGradient>
      </defs>
    </svg>
  );
}
