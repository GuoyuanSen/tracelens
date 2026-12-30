// Chrome serializes datetime-local without seconds when they are zero.
// The caller supplies a Date already shifted to the test's wall clock.
module.exports=function dateTimeInput(date){
  return date.toISOString().slice(0,19).replace(/:00$/,'');
};
