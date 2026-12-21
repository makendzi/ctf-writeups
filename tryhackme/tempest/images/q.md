const encoded = 'eXJ0LGVtLGtjYWg=';
const decoded = atob(encoded);                           // "yrt,em,kcah"
const reversed = decoded.split('').reverse().join('');   // "hack,me,try"
const parts = reversed.split(',');                       // [hack,me,try]
const merged = [parts[2], parts[0], parts[1]].join('');  // "tryhackme"
console.log(merged);
