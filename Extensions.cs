using Freekassa.Types;
using Microsoft.AspNetCore.Http;
using System.Security.Cryptography;
using System.Text;

namespace Freekassa.AspNetCore;

public static class Extensions
{
    public static bool ParseAndVerify(this IFormCollection formCollection, string secretWord, out WebhookUpdate? webhookUpdate)
    {
        webhookUpdate = null;

        WebhookUpdate update = new();

        if (string.IsNullOrEmpty(formCollection["MERCHANT_ID"]))
        {
            return false;
        }
        if (!uint.TryParse(formCollection["MERCHANT_ID"], out uint merchantId))
        {
            return false;
        }
        update.MerchantId = merchantId;

        if (string.IsNullOrEmpty(formCollection["AMOUNT"]))
        {
            return false;
        }
        if (!decimal.TryParse(formCollection["AMOUNT"], out decimal orderAmount))
        {
            return false;
        }
        update.OrderAmount = orderAmount;

        if (string.IsNullOrEmpty(formCollection["intid"]))
        {
            return false;
        }
        if (!uint.TryParse(formCollection["intid"], out uint operationId))
        {
            return false;
        }
        update.OperationId = operationId;

        if (string.IsNullOrEmpty(formCollection["MERCHANT_ORDER_ID"]))
        {
            return false;
        }
        update.OrderId = formCollection["MERCHANT_ORDER_ID"]!;

        if (string.IsNullOrEmpty(formCollection["P_EMAIL"]))
        {
            return false;
        }
        update.PayerEmail = formCollection["P_EMAIL"]!;

        update.PayerPhone = formCollection["P_PHONE"];

        if (string.IsNullOrEmpty(formCollection["CUR_ID"]))
        {
            return false;
        }
        if (!byte.TryParse(formCollection["CUR_ID"], out byte currencyId))
        {
            return false;
        }
        update.CurrencyId = currencyId;

        update.PayerAccount = formCollection["payer_account"];

        if (!string.IsNullOrEmpty(formCollection["commission"]))
        {
            if (!decimal.TryParse(formCollection["commission"], out decimal commission))
            {
                return false;
            }
            update.Commission = commission;
        }

        foreach (string key in formCollection.Keys)
        {
            if (key is null || !key.StartsWith("us_"))
            {
                continue;
            }

            if (string.IsNullOrEmpty(formCollection[key]))
            {
                continue;
            }

            update.Payload[key[3..]] = formCollection[key]!;
        }

        if (string.IsNullOrEmpty(formCollection["SIGN"]))
        {
            return false;
        }

        byte[] inputBytes = Encoding.ASCII.GetBytes($"{update.MerchantId}:{update.OrderAmount}:{secretWord}:{update.OrderId}");
        byte[] hashBytes = MD5.HashData(inputBytes);
        byte[] signatureBytes = Convert.FromHexString(formCollection["SIGN"]!);

        if (!CryptographicOperations.FixedTimeEquals(hashBytes, signatureBytes))
        {
            return false;
        }

        webhookUpdate = update;
        return true;
    }
}
