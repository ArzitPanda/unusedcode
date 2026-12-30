// Sample TS file with dead code, commented code and PII
const usedHelper = (x: number) => x * 2;

// Dead function (never referenced)
function deadFunction() {
  console.log("never used");
}

// const apiKey = 'AKIAIOSFODNN7EXAMPLE';

const config = {
  // password: 'Sup3rSecret!',
  pan: 'ABCDE1234F',
  mobile: '9876543210',
  email: 'user@example.com',
};

export { usedHelper };