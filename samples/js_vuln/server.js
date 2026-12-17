function renderGreeting(userInput) {
  // Vulnerable to Cross-Site Scripting (CWE-79)
  document.getElementById("greeting").innerHTML = "Hello " + userInput;
}

function runCalculator(expr) {
  // Vulnerable to Code Injection (CWE-95)
  return eval(expr);
}
