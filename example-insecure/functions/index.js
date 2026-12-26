exports.pay = functions.https.onCall(async (data) => { return stripe.charges.create({ amount: data.amount }); });
